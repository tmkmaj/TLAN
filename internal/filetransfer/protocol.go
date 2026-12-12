// Package filetransfer implements TLAN's built-in LAN file transfer plugin
// (plugin ID "file-transfer") speaking the TLFT/1 framed binary protocol over
// TLAN's WireGuard virtual IP TCP socket.
package filetransfer

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// DefaultPort is the TLAN virtual-LAN TCP port for file transfers.
	DefaultPort = 19420

	// ProtocolPreamble identifies TLFT/1 connections.
	ProtocolPreamble = "TLFT\x01"

	// MaxControlFrameSize caps JSON control messages at 1 MiB.
	MaxControlFrameSize = 1 * 1024 * 1024

	// ChunkSize is the streaming chunk size (256 KiB).
	ChunkSize = 256 * 1024

	// MaxChunkFrameSize is 4-byte file index + 256 KiB data.
	MaxChunkFrameSize = 4 + ChunkSize

	// MaxFilesPerOffer bounds the number of files in one offer.
	MaxFilesPerOffer = 128

	// MaxConcurrentPeerSends caps simultaneous outgoing peer transfers.
	MaxConcurrentPeerSends = 4

	DefaultIOTimeout      = 30 * time.Second
	DefaultConsentTimeout = 65 * time.Second
	DefaultDialTimeout    = 10 * time.Second
)

// TLFT/1 message type bytes.
const (
	MsgOffer     byte = 0x01
	MsgDecision  byte = 0x02
	MsgFileStart byte = 0x03
	MsgFileChunk byte = 0x04
	MsgFileEnd   byte = 0x05
	MsgFileAck   byte = 0x06
	MsgCancel    byte = 0x07
)

// Standardized rejection reason codes in DECISION messages.
const (
	ReasonRejected           = "rejected"
	ReasonPluginNotInstalled = "plugin_not_installed"
	ReasonUnauthorized       = "unauthorized"
	ReasonTimeout            = "timeout"
	ReasonDiskFull           = "disk_full"
	ReasonInvalidOffer       = "invalid_offer"
)

// FileMeta describes one file offered in a TLFT/1 transfer.
type FileMeta struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// OfferMessage is sent by sender (A -> B) as MsgOffer (0x01).
type OfferMessage struct {
	TransferID       string     `json:"transfer_id"`
	NetworkID        string     `json:"network_id"`
	SenderDeviceID   string     `json:"sender_device_id"`
	SenderName       string     `json:"sender_name"`
	ReceiverDeviceID string     `json:"receiver_device_id"`
	PluginID         string     `json:"plugin_id"`
	Files            []FileMeta `json:"files"`
}

// DecisionMessage is returned by receiver (B -> A) as MsgDecision (0x02).
type DecisionMessage struct {
	TransferID   string `json:"transfer_id"`
	Accepted     bool   `json:"accepted"`
	AutoAccepted bool   `json:"auto_accepted,omitempty"`
	ReasonCode   string `json:"reason_code,omitempty"`
	Message      string `json:"message,omitempty"`
}

// FileStartMessage precedes a file's data chunks (A -> B, MsgFileStart 0x03).
type FileStartMessage struct {
	TransferID string `json:"transfer_id"`
	FileID     string `json:"file_id"`
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
}

// FileEndMessage marks the end of a file's chunks (A -> B, MsgFileEnd 0x05).
type FileEndMessage struct {
	TransferID string `json:"transfer_id"`
	FileID     string `json:"file_id"`
	SHA256     string `json:"sha256"`
}

// FileAckMessage confirms atomic save and SHA-256 verification (B -> A, MsgFileAck 0x06).
type FileAckMessage struct {
	TransferID     string `json:"transfer_id"`
	FileID         string `json:"file_id"`
	OK             bool   `json:"ok"`
	SHA256Verified bool   `json:"sha256_verified"`
	SavedName      string `json:"saved_name,omitempty"`
	Error          string `json:"error,omitempty"`
}

// CancelMessage aborts an in-flight transfer from either side (MsgCancel 0x07).
type CancelMessage struct {
	TransferID string `json:"transfer_id"`
	Reason     string `json:"reason,omitempty"`
}

func writePreamble(w io.Writer) error {
	_, err := io.WriteString(w, ProtocolPreamble)
	return err
}

func readPreamble(r io.Reader) error {
	var buf [len(ProtocolPreamble)]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return fmt.Errorf("read TLFT preamble: %w", err)
	}
	if string(buf[:]) != ProtocolPreamble {
		return errors.New("invalid TLFT protocol preamble")
	}
	return nil
}

func writeFrame(w io.Writer, msgType byte, payload []byte) error {
	var header [5]byte
	header[0] = msgType
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readFrame(r io.Reader, maxLen uint32) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	msgType := header[0]
	length := binary.BigEndian.Uint32(header[1:])
	if length > maxLen {
		return 0, nil, fmt.Errorf("frame type 0x%02x length %d exceeds limit %d", msgType, length, maxLen)
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return msgType, payload, nil
}

func writeJSONFrame(w io.Writer, msgType byte, v any) error {
	encoded, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(encoded) > MaxControlFrameSize {
		return fmt.Errorf("control message exceeds %d bytes", MaxControlFrameSize)
	}
	return writeFrame(w, msgType, encoded)
}

func writeChunkFrame(w io.Writer, fileIdx uint32, chunk []byte) error {
	if len(chunk) > ChunkSize {
		return fmt.Errorf("chunk size %d exceeds %d", len(chunk), ChunkSize)
	}
	var header [9]byte
	header[0] = MsgFileChunk
	binary.BigEndian.PutUint32(header[1:5], uint32(4+len(chunk)))
	binary.BigEndian.PutUint32(header[5:9], fileIdx)
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(chunk) > 0 {
		_, err := w.Write(chunk)
		return err
	}
	return nil
}

func parseChunkFrame(payload []byte) (uint32, []byte, error) {
	if len(payload) < 4 {
		return 0, nil, errors.New("truncated file chunk frame")
	}
	fileIdx := binary.BigEndian.Uint32(payload[:4])
	data := payload[4:]
	if len(data) > ChunkSize {
		return 0, nil, fmt.Errorf("chunk payload %d exceeds %d", len(data), ChunkSize)
	}
	return fileIdx, data, nil
}

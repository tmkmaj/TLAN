package remotedesktop

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"
)

const (
	// DefaultControlPort is the virtual-LAN TCP port for remote desktop control,
	// handshake, stream settings, input events, and clipboard sync.
	DefaultControlPort = 19430

	// DefaultMediaPort is the virtual-LAN UDP port for low-latency video frames,
	// NACK retransmissions, and Ping/Pong RTT probes.
	DefaultMediaPort = 19431

	// ControlPreamble identifies TLRD/1 TCP control connections.
	ControlPreamble = "TLRD\x01"

	// MaxControlFrameSize caps TCP control messages (covers 1 MiB clipboard).
	MaxControlFrameSize = 2 * 1024 * 1024

	// MaxClipboardBytes caps synchronized clipboard text to 1 MiB.
	MaxClipboardBytes = 1 * 1024 * 1024

	// UDPHeaderSize is the fixed 32-byte binary header on every TLRD/1 UDP packet.
	UDPHeaderSize = 32

	// MaxUDPFragmentPayload is chosen so 32B header + 1168B payload = 1200B UDP
	// payload (+ 28B IPv4/UDP = 1228B), staying strictly below TLAN WireGuard's
	// 1280B MTU to avoid IP fragmentation.
	MaxUDPFragmentPayload = 1168

	// MaxUDPPacketSize is UDPHeaderSize + MaxUDPFragmentPayload (1200 bytes).
	MaxUDPPacketSize = UDPHeaderSize + MaxUDPFragmentPayload

	// MaxFragmentsPerFrame caps single encoded frame size (~1.1 MiB) to guard
	// memory against malformed headers.
	MaxFragmentsPerFrame = 1024

	// DefaultConsentTimeout is how long the controller waits for host approval.
	DefaultConsentTimeout           = 65 * time.Second
	DefaultDialTimeout              = 10 * time.Second
	DefaultIOTimeout                = 15 * time.Second
	DefaultControlHeartbeatInterval = 10 * time.Second
	DefaultControlReadTimeout       = 45 * time.Second
	DefaultControlWriteTimeout      = 15 * time.Second
)

// TCP control message types (TLRD/1).
const (
	MsgSessionOffer    byte = 0x01
	MsgSessionDecision byte = 0x02
	MsgStreamConfig    byte = 0x03
	MsgStreamState     byte = 0x04
	MsgInputEvent      byte = 0x05
	MsgClipboard       byte = 0x06
	MsgRequestKeyframe byte = 0x07
	MsgDisconnect      byte = 0x08
	MsgHeartbeat       byte = 0x09
)

// UDP packet types (TLRD/1 media channel).
const (
	UDPVideoFrag byte = 0x10
	UDPPing      byte = 0x11
	UDPPong      byte = 0x12
	UDPNack      byte = 0x13
	UDPHello     byte = 0x14
	UDPFeedback  byte = 0x15
)

// UDP flags bitmask.
const (
	UDPFlagKeyFrame byte = 1 << 0
)

// Codec wire identifiers stored in UDP flags bits [1..3].
const (
	CodecWireH264 byte = 0
	CodecWireJPEG byte = 1
)

// Standardized rejection / disconnect reason codes.
const (
	ReasonRejected           = "rejected"
	ReasonPluginNotInstalled = "plugin_not_installed"
	ReasonUnauthorized       = "unauthorized"
	ReasonTimeout            = "timeout"
	ReasonInvalidOffer       = "invalid_offer"
	ReasonBusy               = "busy"
	ReasonUserClosed         = "user_closed"
	ReasonHostDisconnected   = "host_disconnected"
	ReasonEmergencyHotkey    = "emergency_hotkey"
	ReasonPluginDisabled     = "plugin_disabled"
)

// SessionOfferMessage is sent Controller -> Host over TCP (0x01).
type SessionOfferMessage struct {
	SessionID         string        `json:"session_id"`
	SessionTag        uint64        `json:"session_tag"`
	NetworkID         string        `json:"network_id"`
	SenderDeviceID    string        `json:"sender_device_id"`
	SenderName        string        `json:"sender_name"`
	ReceiverDeviceID  string        `json:"receiver_device_id"`
	PluginID          string        `json:"plugin_id"`
	ControllerUDPPort int           `json:"controller_udp_port"`
	Quality           QualityPreset `json:"quality"`
	FPS               int           `json:"fps"`
	ViewOnly          bool          `json:"view_only"`
	RelayMode         bool          `json:"relay_mode,omitempty"`
}

// SessionDecisionMessage is returned Host -> Controller over TCP (0x02).
type SessionDecisionMessage struct {
	SessionID       string `json:"session_id"`
	Accepted        bool   `json:"accepted"`
	AutoAccepted    bool   `json:"auto_accepted,omitempty"`
	ReasonCode      string `json:"reason_code,omitempty"`
	Message         string `json:"message,omitempty"`
	HostUDPPort     int    `json:"host_udp_port,omitempty"`
	NativeWidth     int    `json:"native_width,omitempty"`
	NativeHeight    int    `json:"native_height,omitempty"`
	HostMaxFPS      int    `json:"host_max_fps,omitempty"`
	EffectiveWidth  int    `json:"effective_width,omitempty"`
	EffectiveHeight int    `json:"effective_height,omitempty"`
	EffectiveFPS    int    `json:"effective_fps,omitempty"`
	Codec           string `json:"codec,omitempty"`
	CaptureMode     string `json:"capture_mode,omitempty"`
	ViewOnly        bool   `json:"view_only,omitempty"`
}

// StreamConfigMessage is sent Controller -> Host over TCP (0x03) to hot-switch
// quality, FPS, or view-only mode without tearing down the session.
type StreamConfigMessage struct {
	SessionID   string        `json:"session_id"`
	Quality     QualityPreset `json:"quality"`
	FPS         int           `json:"fps"`
	ViewOnly    bool          `json:"view_only"`
	RelayMode   bool          `json:"relay_mode,omitempty"`
	BitrateKbps int           `json:"bitrate_kbps,omitempty"`
}

// StreamStateMessage is sent Host -> Controller over TCP (0x04) whenever
// negotiated output geometry, FPS, codec, or secure-desktop status changes.
type StreamStateMessage struct {
	SessionID       string        `json:"session_id"`
	Quality         QualityPreset `json:"quality"`
	NativeWidth     int           `json:"native_width"`
	NativeHeight    int           `json:"native_height"`
	HostMaxFPS      int           `json:"host_max_fps"`
	EffectiveWidth  int           `json:"effective_width"`
	EffectiveHeight int           `json:"effective_height"`
	EffectiveFPS    int           `json:"effective_fps"`
	RequestedFPS    int           `json:"requested_fps"`
	FPSClamped      bool          `json:"fps_clamped"`
	BitrateKbps     int           `json:"bitrate_kbps"`
	Codec           string        `json:"codec"`
	CaptureMode     string        `json:"capture_mode"`
	ViewOnly        bool          `json:"view_only"`
	SecureDesktop   bool          `json:"secure_desktop,omitempty"`
}

// ClipboardMessage carries bidirectional UTF-8 clipboard text (0x06).
type ClipboardMessage struct {
	SessionID string `json:"session_id"`
	Text      string `json:"text"`
}

// KeyframeRequestMessage requests an immediate IDR keyframe (0x07).
type KeyframeRequestMessage struct {
	SessionID string `json:"session_id"`
	Reason    string `json:"reason,omitempty"`
}

// DisconnectMessage terminates a session cleanly (0x08).
type DisconnectMessage struct {
	SessionID  string `json:"session_id"`
	ReasonCode string `json:"reason_code,omitempty"`
	Message    string `json:"message,omitempty"`
}

// InputKind classifies compact binary remote input events (MsgInputEvent 0x05).
type InputKind uint8

const (
	InputMouseMove   InputKind = 1
	InputMouseDown   InputKind = 2
	InputMouseUp     InputKind = 3
	InputMouseWheel  InputKind = 4
	InputMouseHWheel InputKind = 5
	InputKeyDown     InputKind = 6
	InputKeyUp       InputKind = 7
	InputReleaseAll  InputKind = 8
)

// Mouse button codes.
const (
	MouseBtnLeft   uint8 = 1
	MouseBtnRight  uint8 = 2
	MouseBtnMiddle uint8 = 3
	MouseBtnX1     uint8 = 4
	MouseBtnX2     uint8 = 5
)

// InputEvent is serialized as a fixed 12-byte binary frame for zero-GC
// high-frequency mouse/keyboard forwarding.
type InputEvent struct {
	Kind     InputKind
	Button   uint8  // Mouse button for MouseDown/Up
	Flags    uint8  // Key extended bit (1<<0)
	Reserved uint8
	X        uint16 // Normalized 0..65535 on host primary screen
	Y        uint16 // Normalized 0..65535 on host primary screen
	Delta    int16  // Wheel delta (e.g. +120 / -120) or ScanCode for keyboard
	VKey     uint16 // Windows VK_* virtual key code
}

const inputEventBinarySize = 12

// EncodeInputEvent encodes ev into a 12-byte slice.
func EncodeInputEvent(ev InputEvent) []byte {
	var buf [inputEventBinarySize]byte
	buf[0] = byte(ev.Kind)
	buf[1] = ev.Button
	buf[2] = ev.Flags
	buf[3] = ev.Reserved
	binary.BigEndian.PutUint16(buf[4:6], ev.X)
	binary.BigEndian.PutUint16(buf[6:8], ev.Y)
	binary.BigEndian.PutUint16(buf[8:10], uint16(ev.Delta))
	binary.BigEndian.PutUint16(buf[10:12], ev.VKey)
	return buf[:]
}

// DecodeInputEvent parses a 12-byte binary InputEvent.
func DecodeInputEvent(b []byte) (InputEvent, error) {
	if len(b) != inputEventBinarySize {
		return InputEvent{}, fmt.Errorf("invalid input event length %d", len(b))
	}
	return InputEvent{
		Kind:     InputKind(b[0]),
		Button:   b[1],
		Flags:    b[2],
		Reserved: b[3],
		X:        binary.BigEndian.Uint16(b[4:6]),
		Y:        binary.BigEndian.Uint16(b[6:8]),
		Delta:    int16(binary.BigEndian.Uint16(b[8:10])),
		VKey:     binary.BigEndian.Uint16(b[10:12]),
	}, nil
}

// --- TCP Control Framing ---

func writeControlPreamble(w io.Writer) error {
	_, err := io.WriteString(w, ControlPreamble)
	return err
}

func readControlPreamble(r io.Reader) error {
	var buf [len(ControlPreamble)]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return fmt.Errorf("read TLRD preamble: %w", err)
	}
	if string(buf[:]) != ControlPreamble {
		return errors.New("invalid TLRD protocol preamble")
	}
	return nil
}

func writeControlFrame(w io.Writer, msgType byte, payload []byte) error {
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

func writeControlJSON(w io.Writer, msgType byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeControlFrame(w, msgType, raw)
}

func readControlFrame(r io.Reader, maxLen uint32) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	msgType := header[0]
	length := binary.BigEndian.Uint32(header[1:])
	if length > maxLen {
		return 0, nil, fmt.Errorf("control frame type 0x%02x exceeds max size (%d > %d)", msgType, length, maxLen)
	}
	if length == 0 {
		return msgType, nil, nil
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return msgType, payload, nil
}

// --- UDP Media & Telemetry Framing (<= 1200B per datagram) ---

// UDPPacketHeader is the fixed 32-byte header on every UDP datagram.
type UDPPacketHeader struct {
	Type       byte
	Flags      byte // bit 0: keyframe; bits 1..3: codec wire ID
	SessionTag uint64
	SeqNum     uint32
	FrameID    uint32
	FragIdx    uint16
	FragCount  uint16
	Width      uint16
	Height     uint16
	EncodeUs   uint32
}

// IsKeyFrame reports whether the keyframe flag is set.
func (h UDPPacketHeader) IsKeyFrame() bool {
	return (h.Flags & UDPFlagKeyFrame) != 0
}

// CodecWire extracts the codec identifier from Flags bits [1..3].
func (h UDPPacketHeader) CodecWire() byte {
	return (h.Flags >> 1) & 0x07
}

// MakeUDPFlags constructs the Flags byte from keyframe and codec wire ID.
func MakeUDPFlags(keyframe bool, codecWire byte) byte {
	var f byte
	if keyframe {
		f |= UDPFlagKeyFrame
	}
	f |= (codecWire & 0x07) << 1
	return f
}

// MarshalUDPPacket serializes hdr + payload into dst (allocating if dst is too small).
func MarshalUDPPacket(dst []byte, hdr UDPPacketHeader, payload []byte) []byte {
	need := UDPHeaderSize + len(payload)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	dst[0] = 'R'
	dst[1] = 'D'
	dst[2] = hdr.Type
	dst[3] = hdr.Flags
	binary.BigEndian.PutUint64(dst[4:12], hdr.SessionTag)
	binary.BigEndian.PutUint32(dst[12:16], hdr.SeqNum)
	binary.BigEndian.PutUint32(dst[16:20], hdr.FrameID)
	binary.BigEndian.PutUint16(dst[20:22], hdr.FragIdx)
	binary.BigEndian.PutUint16(dst[22:24], hdr.FragCount)
	binary.BigEndian.PutUint16(dst[24:26], hdr.Width)
	binary.BigEndian.PutUint16(dst[26:28], hdr.Height)
	binary.BigEndian.PutUint32(dst[28:32], hdr.EncodeUs)
	if len(payload) > 0 {
		copy(dst[UDPHeaderSize:], payload)
	}
	return dst
}

// ParseUDPPacket validates and decodes a TLRD/1 UDP datagram.
func ParseUDPPacket(raw []byte) (UDPPacketHeader, []byte, error) {
	if len(raw) < UDPHeaderSize {
		return UDPPacketHeader{}, nil, errors.New("udp packet shorter than header")
	}
	if raw[0] != 'R' || raw[1] != 'D' {
		return UDPPacketHeader{}, nil, errors.New("invalid udp packet magic")
	}
	hdr := UDPPacketHeader{
		Type:       raw[2],
		Flags:      raw[3],
		SessionTag: binary.BigEndian.Uint64(raw[4:12]),
		SeqNum:     binary.BigEndian.Uint32(raw[12:16]),
		FrameID:    binary.BigEndian.Uint32(raw[16:20]),
		FragIdx:    binary.BigEndian.Uint16(raw[20:22]),
		FragCount:  binary.BigEndian.Uint16(raw[22:24]),
		Width:      binary.BigEndian.Uint16(raw[24:26]),
		Height:     binary.BigEndian.Uint16(raw[26:28]),
		EncodeUs:   binary.BigEndian.Uint32(raw[28:32]),
	}
	return hdr, raw[UDPHeaderSize:], nil
}

// NackEntry identifies one missing UDP video fragment.
type NackEntry struct {
	FrameID uint32
	FragIdx uint16
}

// EncodeNackPayload encodes up to 32 missing fragment descriptors (6 bytes each).
func EncodeNackPayload(entries []NackEntry) []byte {
	if len(entries) > 32 {
		entries = entries[:32]
	}
	buf := make([]byte, len(entries)*6)
	for i, e := range entries {
		off := i * 6
		binary.BigEndian.PutUint32(buf[off:off+4], e.FrameID)
		binary.BigEndian.PutUint16(buf[off+4:off+6], e.FragIdx)
	}
	return buf
}

// DecodeNackPayload parses NACK entries from a UDPNack packet payload.
func DecodeNackPayload(payload []byte) []NackEntry {
	n := len(payload) / 6
	if n == 0 {
		return nil
	}
	if n > 32 {
		n = 32
	}
	out := make([]NackEntry, n)
	for i := 0; i < n; i++ {
		off := i * 6
		out[i] = NackEntry{
			FrameID: binary.BigEndian.Uint32(payload[off : off+4]),
			FragIdx: binary.BigEndian.Uint16(payload[off+4 : off+6]),
		}
	}
	return out
}

// FeedbackMetrics carries compact receiver-side transport telemetry sent from
// Controller -> Host every ~250ms (UDPFeedback 0x15) to drive real-time adaptive
// bitrate control (GCC-lite) and prevent high-quality latency blowup.
type FeedbackMetrics struct {
	RTTUs        uint32 // Smoothed RTT in microseconds
	LossPermille uint32 // Packet loss in 0.1% units (e.g. 25 = 2.5%)
	RecvBPS      uint32 // Observed receive bitrate in bits per second
	NACKDelta    uint32 // Missing fragments NACKed since previous feedback
}

// EncodeFeedbackPayload encodes FeedbackMetrics into a fixed 16-byte payload.
func EncodeFeedbackPayload(m FeedbackMetrics) []byte {
	buf := make([]byte, 16)
	binary.BigEndian.PutUint32(buf[0:4], m.RTTUs)
	binary.BigEndian.PutUint32(buf[4:8], m.LossPermille)
	binary.BigEndian.PutUint32(buf[8:12], m.RecvBPS)
	binary.BigEndian.PutUint32(buf[12:16], m.NACKDelta)
	return buf
}

// DecodeFeedbackPayload parses a 16-byte UDPFeedback payload.
func DecodeFeedbackPayload(payload []byte) (FeedbackMetrics, bool) {
	if len(payload) < 16 {
		return FeedbackMetrics{}, false
	}
	return FeedbackMetrics{
		RTTUs:        binary.BigEndian.Uint32(payload[0:4]),
		LossPermille: binary.BigEndian.Uint32(payload[4:8]),
		RecvBPS:      binary.BigEndian.Uint32(payload[8:12]),
		NACKDelta:    binary.BigEndian.Uint32(payload[12:16]),
	}, true
}

// FragmentFrame splits an encoded frame into MTU-safe UDP datagrams.
func FragmentFrame(
	sessionTag uint64,
	nextSeq func() uint32,
	frameID uint32,
	codecWire byte,
	keyframe bool,
	width, height uint16,
	encodeUs uint32,
	data []byte,
) ([][]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("cannot fragment empty frame")
	}
	fragCount := (len(data) + MaxUDPFragmentPayload - 1) / MaxUDPFragmentPayload
	if fragCount > MaxFragmentsPerFrame {
		return nil, fmt.Errorf("encoded frame too large (%d fragments > %d)", fragCount, MaxFragmentsPerFrame)
	}
	flags := MakeUDPFlags(keyframe, codecWire)
	pkts := make([][]byte, fragCount)
	for i := 0; i < fragCount; i++ {
		start := i * MaxUDPFragmentPayload
		end := start + MaxUDPFragmentPayload
		if end > len(data) {
			end = len(data)
		}
		hdr := UDPPacketHeader{
			Type:       UDPVideoFrag,
			Flags:      flags,
			SessionTag: sessionTag,
			SeqNum:     nextSeq(),
			FrameID:    frameID,
			FragIdx:    uint16(i),
			FragCount:  uint16(fragCount),
			Width:      width,
			Height:     height,
			EncodeUs:   encodeUs,
		}
		pkts[i] = MarshalUDPPacket(nil, hdr, data[start:end])
	}
	return pkts, nil
}

// AssembledFrame is produced by FrameReassembler once all fragments arrive.
type AssembledFrame struct {
	FrameID   uint32
	KeyFrame  bool
	CodecWire byte
	Width     int
	Height    int
	EncodeUs  uint32
	Data      []byte
}

type partialFrame struct {
	frameID    uint32
	keyframe   bool
	codecWire  byte
	width      uint16
	height     uint16
	encodeUs   uint32
	fragCount  uint16
	received   uint16
	frags      [][]byte
	firstSeen  time.Time
	lastNackAt time.Time
	nacksSent  int
}

// FrameReassembler reassembles UDP video fragments into complete frames while
// emitting NACK hints for missing packets and dropping stale incomplete frames
// so latency never snowballs.
type FrameReassembler struct {
	mu             sync.Mutex
	partials       map[uint32]*partialFrame
	lastDelivered  uint32
	hasDelivered   bool
	maxPartialAge  time.Duration
	maxBuffered    int
}

// NewFrameReassembler constructs a FrameReassembler tuned for low-latency streaming.
func NewFrameReassembler() *FrameReassembler {
	return &FrameReassembler{
		partials:      make(map[uint32]*partialFrame, 8),
		maxPartialAge: 180 * time.Millisecond,
		maxBuffered:   8,
	}
}

// Reset clears any buffered partial frames (e.g. after resolution switch).
func (r *FrameReassembler) Reset() {
	r.mu.Lock()
	clear(r.partials)
	r.hasDelivered = false
	r.lastDelivered = 0
	r.mu.Unlock()
}

// Push ingests one UDP video fragment. If the frame completes, it returns
// (frame, droppedAnyStale, true).
func (r *FrameReassembler) Push(hdr UDPPacketHeader, payload []byte, now time.Time) (*AssembledFrame, bool) {
	if hdr.FragCount == 0 || hdr.FragCount > MaxFragmentsPerFrame || hdr.FragIdx >= hdr.FragCount {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.hasDelivered && seqLessOrEqual32(hdr.FrameID, r.lastDelivered) {
		return nil, false
	}

	pf, ok := r.partials[hdr.FrameID]
	if !ok {
		// Evict oldest partials if map grows too big.
		if len(r.partials) >= r.maxBuffered {
			var oldestID uint32
			var oldestTime time.Time
			first := true
			for id, item := range r.partials {
				if first || item.firstSeen.Before(oldestTime) {
					first = false
					oldestID = id
					oldestTime = item.firstSeen
				}
			}
			delete(r.partials, oldestID)
		}
		pf = &partialFrame{
			frameID:   hdr.FrameID,
			keyframe:  hdr.IsKeyFrame(),
			codecWire: hdr.CodecWire(),
			width:     hdr.Width,
			height:    hdr.Height,
			encodeUs:  hdr.EncodeUs,
			fragCount: hdr.FragCount,
			frags:     make([][]byte, hdr.FragCount),
			firstSeen: now,
		}
		r.partials[hdr.FrameID] = pf
	}
	if pf.fragCount != hdr.FragCount {
		return nil, false
	}
	if pf.frags[hdr.FragIdx] == nil {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		pf.frags[hdr.FragIdx] = cp
		pf.received++
	}
	if pf.received < pf.fragCount {
		return nil, false
	}

	// Frame complete! Concatenate fragments and drop any older incomplete frames.
	totalLen := 0
	for _, f := range pf.frags {
		totalLen += len(f)
	}
	data := make([]byte, 0, totalLen)
	for _, f := range pf.frags {
		data = append(data, f...)
	}
	delete(r.partials, hdr.FrameID)
	droppedOlder := false
	for id := range r.partials {
		if seqLessOrEqual32(id, hdr.FrameID) {
			delete(r.partials, id)
			droppedOlder = true
		}
	}
	r.lastDelivered = hdr.FrameID
	r.hasDelivered = true

	return &AssembledFrame{
		FrameID:   pf.frameID,
		KeyFrame:  pf.keyframe,
		CodecWire: pf.codecWire,
		Width:     int(pf.width),
		Height:    int(pf.height),
		EncodeUs:  pf.encodeUs,
		Data:      data,
	}, droppedOlder
}

// CollectNacksAndExpire returns missing fragments worth NACKing and reports
// whether any frame timed out incomplete (signaling that a PLI keyframe should
// be requested).
func (r *FrameReassembler) CollectNacksAndExpire(now time.Time, nackCooldown time.Duration) (nacks []NackEntry, expiredIncomplete bool) {
	if nackCooldown <= 0 {
		nackCooldown = 20 * time.Millisecond
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, pf := range r.partials {
		age := now.Sub(pf.firstSeen)
		if age > r.maxPartialAge {
			delete(r.partials, id)
			expiredIncomplete = true
			continue
		}
		if age >= 8*time.Millisecond && pf.nacksSent < 2 && (pf.lastNackAt.IsZero() || now.Sub(pf.lastNackAt) >= nackCooldown) {
			added := false
			for i := uint16(0); i < pf.fragCount && len(nacks) < 32; i++ {
				if pf.frags[i] == nil {
					nacks = append(nacks, NackEntry{FrameID: pf.frameID, FragIdx: i})
					added = true
				}
			}
			if added {
				pf.lastNackAt = now
				pf.nacksSent++
			}
		}
	}
	return nacks, expiredIncomplete
}

func seqLessOrEqual32(a, b uint32) bool {
	return a == b || int32(a-b) < 0
}

// --- Sliding-Window Network & Video Telemetry Tracker ---

type timedBytes struct {
	at    time.Time
	bytes int64
}

type seqEvent struct {
	at       time.Time
	received uint64
	lost     uint64
}

// TelemetryTracker computes smooth 1s bitrate/FPS, 2s packet loss %, and
// EWMA RTT for the real-time HUD overlay.
type TelemetryTracker struct {
	mu          sync.Mutex
	rttMs       float64
	hasRTT      bool
	byteWindow  []timedBytes
	frameWindow []time.Time
	seqWindow   []seqEvent
	hasSeq      bool
	maxSeq      uint32
	seenRecent  map[uint32]struct{}
	nackCount   uint64
	kfCount     uint64
	encodeMs    float64
	decodeMs    float64
}

// NewTelemetryTracker creates an empty TelemetryTracker.
func NewTelemetryTracker() *TelemetryTracker {
	return &TelemetryTracker{
		seenRecent: make(map[uint32]struct{}, 256),
	}
}

// RecordRTT updates the EWMA smoothed RTT in milliseconds.
func (t *TelemetryTracker) RecordRTT(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	if ms < 0 {
		ms = 0
	}
	t.mu.Lock()
	if !t.hasRTT {
		t.rttMs = ms
		t.hasRTT = true
	} else {
		t.rttMs = t.rttMs*0.7 + ms*0.3
	}
	t.mu.Unlock()
}

// RecordUDPPacket records an incoming UDP datagram for bitrate & packet loss %.
func (t *TelemetryTracker) RecordUDPPacket(seq uint32, nBytes int, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if nBytes > 0 {
		t.byteWindow = append(t.byteWindow, timedBytes{at: now, bytes: int64(nBytes)})
	}
	if !t.hasSeq {
		t.hasSeq = true
		t.maxSeq = seq
		t.seenRecent[seq] = struct{}{}
		t.seqWindow = append(t.seqWindow, seqEvent{at: now, received: 1})
		return
	}

	diff := int32(seq - t.maxSeq)
	switch {
	case diff == 1:
		t.maxSeq = seq
		t.seenRecent[seq] = struct{}{}
		t.seqWindow = append(t.seqWindow, seqEvent{at: now, received: 1})
	case diff > 1:
		// Gap detected: diff-1 packets skipped (may arrive late/retransmitted).
		gap := uint64(diff - 1)
		if gap > 512 {
			gap = 0 // sequence reset / massive jump
		}
		t.maxSeq = seq
		t.seenRecent[seq] = struct{}{}
		t.seqWindow = append(t.seqWindow, seqEvent{at: now, received: 1, lost: gap})
	case diff <= 0:
		// Out-of-order or retransmitted packet arrived; credit it back if unseen.
		if _, dup := t.seenRecent[seq]; !dup {
			t.seenRecent[seq] = struct{}{}
			t.seqWindow = append(t.seqWindow, seqEvent{at: now, received: 1})
			// Cancel 1 previously counted loss in the current window if present.
			for i := len(t.seqWindow) - 1; i >= 0; i-- {
				if t.seqWindow[i].lost > 0 {
					t.seqWindow[i].lost--
					break
				}
			}
		}
	}

	// Prune seenRecent map periodically so memory stays bounded.
	if len(t.seenRecent) > 1024 {
		cutoff := t.maxSeq - 512
		for k := range t.seenRecent {
			if int32(k-cutoff) < 0 {
				delete(t.seenRecent, k)
			}
		}
	}
}

// RecordRenderedFrame logs one decoded/presented video frame and codec timings.
func (t *TelemetryTracker) RecordRenderedFrame(encodeUs uint32, decodeMs float64, keyframe bool, now time.Time) {
	t.mu.Lock()
	t.frameWindow = append(t.frameWindow, now)
	if encodeUs > 0 {
		encMs := float64(encodeUs) / 1000.0
		if t.encodeMs == 0 {
			t.encodeMs = encMs
		} else {
			t.encodeMs = t.encodeMs*0.8 + encMs*0.2
		}
	}
	if decodeMs > 0 {
		if t.decodeMs == 0 {
			t.decodeMs = decodeMs
		} else {
			t.decodeMs = t.decodeMs*0.8 + decodeMs*0.2
		}
	}
	if keyframe {
		t.kfCount++
	}
	t.mu.Unlock()
}

// RecordNACK increments the NACK packet recovery counter.
func (t *TelemetryTracker) RecordNACK(count int) {
	if count <= 0 {
		return
	}
	t.mu.Lock()
	t.nackCount += uint64(count)
	t.mu.Unlock()
}

// Snapshot returns smoothed real-time telemetry metrics at now.
func (t *TelemetryTracker) Snapshot(now time.Time) (rttMs float64, bytesPerSec int64, fps float64, lossPct float64, encodeMs, decodeMs float64, nacks, keyframes uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	cut1s := now.Add(-1 * time.Second)
	cut2s := now.Add(-2 * time.Second)

	// 1s bitrate window
	keepB := 0
	var sumBytes int64
	for _, item := range t.byteWindow {
		if !item.at.Before(cut1s) {
			t.byteWindow[keepB] = item
			keepB++
			sumBytes += item.bytes
		}
	}
	t.byteWindow = t.byteWindow[:keepB]

	// 1s FPS window
	keepF := 0
	for _, ts := range t.frameWindow {
		if !ts.Before(cut1s) {
			t.frameWindow[keepF] = ts
			keepF++
		}
	}
	t.frameWindow = t.frameWindow[:keepF]

	// 2s packet loss window
	keepS := 0
	var sumRecv, sumLost uint64
	for _, ev := range t.seqWindow {
		if !ev.at.Before(cut2s) {
			t.seqWindow[keepS] = ev
			keepS++
			sumRecv += ev.received
			sumLost += ev.lost
		}
	}
	t.seqWindow = t.seqWindow[:keepS]

	if total := sumRecv + sumLost; total > 0 {
		lossPct = math.Round((float64(sumLost)/float64(total))*1000.0) / 10.0
	}
	return math.Round(t.rttMs*10.0) / 10.0,
		sumBytes,
		float64(len(t.frameWindow)),
		lossPct,
		math.Round(t.encodeMs*10.0) / 10.0,
		math.Round(t.decodeMs*10.0) / 10.0,
		t.nackCount,
		t.kfCount
}

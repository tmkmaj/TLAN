package filetransfer

import (
	"errors"
	"slices"
	"time"

	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

const (
	DirectionSend    = "send"
	DirectionReceive = "receive"

	StatePending        = "pending"
	StateWaitingConsent = "waiting_consent"
	StateTransferring   = "transferring"
	StateCompleted      = "completed"
	StateRejected       = "rejected"
	StateCanceled       = "canceled"
	StateFailed         = "failed"
)

var (
	ErrPeerOffline      = errors.New("peer_offline: target peer is offline")
	ErrNoFiles          = errors.New("no files selected")
	ErrNoRecipients     = errors.New("no recipients selected")
	ErrNotConnected     = errors.New("not connected to virtual LAN")
	ErrTransferRejected = errors.New("transfer_rejected")
	ErrTransferCanceled = errors.New("transfer_canceled")
)

// Decision is returned by OnIncomingOffer when a non-whitelisted peer sends files.
type Decision int

const (
	// DecisionReject declines the incoming file offer.
	DecisionReject Decision = iota
	// DecisionAccept accepts this transfer once.
	DecisionAccept
	// DecisionAcceptAndTrust accepts this transfer, enables AutoAcceptEnabled,
	// and adds the sender's DeviceID to AutoAcceptDeviceIDs.
	DecisionAcceptAndTrust
)

// IncomingOffer describes an authenticated file transfer request awaiting user consent.
type IncomingOffer struct {
	TransferID       string
	NetworkID        string
	SenderDeviceID   string
	SenderName       string
	SenderIP         string
	ReceiverDeviceID string
	Files            []FileMeta
	TotalBytes       int64
}

// TransferSnapshot represents one row in the File Transfer UI progress/history table.
type TransferSnapshot struct {
	TransferID   string    `json:"transfer_id"`
	Direction    string    `json:"direction"`
	PeerID       string    `json:"peer_id"`
	PeerName     string    `json:"peer_name"`
	PeerIP       string    `json:"peer_ip,omitempty"`
	FileNames    []string  `json:"file_names"`
	SavedPaths   []string  `json:"saved_paths,omitempty"`
	TotalBytes   int64     `json:"total_bytes"`
	DoneBytes    int64     `json:"done_bytes"`
	SpeedBPS     int64     `json:"speed_bps"`
	State        string    `json:"state"`
	AutoAccepted bool      `json:"auto_accepted,omitempty"`
	ReasonCode   string    `json:"reason_code,omitempty"`
	Error        string    `json:"error,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Clone returns a deep copy of TransferSnapshot.
func (s TransferSnapshot) Clone() TransferSnapshot {
	s.FileNames = slices.Clone(s.FileNames)
	s.SavedPaths = slices.Clone(s.SavedPaths)
	return s
}

// IsTerminal reports whether the transfer is no longer active.
func (s TransferSnapshot) IsTerminal() bool {
	switch s.State {
	case StateCompleted, StateRejected, StateCanceled, StateFailed:
		return true
	default:
		return false
	}
}

// PeerContext holds the live virtual-LAN identity and peer directory used to
// bind the TCP listener and verify incoming sender IPs against DeviceIDs.
type PeerContext struct {
	Connected      bool
	NetworkID      string
	LocalDeviceID  string
	LocalName      string
	LocalVirtualIP string
	Peers          []clientapi.Device
}

// Clone returns a deep copy of PeerContext.
func (p PeerContext) Clone() PeerContext {
	out := p
	if len(p.Peers) > 0 {
		out.Peers = make([]clientapi.Device, len(p.Peers))
		for i, peer := range p.Peers {
			peer.InstalledPlugins = slices.Clone(peer.InstalledPlugins)
			out.Peers[i] = peer
		}
	}
	return out
}

// SendResult reports the outcome for a single recipient in SendFiles.
type SendResult struct {
	TransferID string
	Peer       clientapi.Device
	State      string
	Error      error
}

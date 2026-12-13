package remotedesktop

import (
	"errors"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

// QualityPreset defines the target streaming resolution tier.
type QualityPreset string

const (
	Quality360p   QualityPreset = "360p"
	Quality480p   QualityPreset = "480p"
	Quality720p   QualityPreset = "720p"
	Quality1080p  QualityPreset = "1080p"
	QualityNative QualityPreset = "native"
)

// AllQualityPresets lists presets in UI display order.
var AllQualityPresets = []QualityPreset{
	Quality360p,
	Quality480p,
	Quality720p,
	Quality1080p,
	QualityNative,
}

// FPS presets. FPSMax (0) automatically adapts to the host monitor's maximum
// supported refresh rate.
const (
	FPS30  = 30
	FPS60  = 60
	FPS90  = 90
	FPS120 = 120
	FPSMax = 0
)

// AllFPSPresets lists FPS presets in UI display order (0 = Auto Max).
var AllFPSPresets = []int{FPS30, FPS60, FPS90, FPS120, FPSMax}

// Decision represents the host user's response to an incoming control offer.
type Decision string

const (
	DecisionAccept         Decision = "accept"
	DecisionAcceptAndTrust Decision = "accept_trust"
	DecisionReject         Decision = "reject"
)

// SessionDirection indicates whether this device is controlling or being controlled.
type SessionDirection string

const (
	DirectionOutgoing SessionDirection = "outgoing" // Controller -> Host
	DirectionIncoming SessionDirection = "incoming" // Host <- Controller
)

// SessionState tracks the lifecycle of a remote desktop session.
type SessionState string

const (
	StateConnecting     SessionState = "connecting"
	StateWaitingConsent SessionState = "waiting_consent"
	StateConnected      SessionState = "connected"
	StateRejected       SessionState = "rejected"
	StateDisconnected   SessionState = "disconnected"
	StateFailed         SessionState = "failed"
)

// IsTerminal reports whether the session has ended.
func (s SessionState) IsTerminal() bool {
	switch s {
	case StateRejected, StateDisconnected, StateFailed:
		return true
	default:
		return false
	}
}

// Standardized errors returned by the remote desktop engine.
var (
	ErrNotConnected   = errors.New("TLAN virtual LAN is not connected")
	ErrPeerOffline    = errors.New("peer is offline")
	ErrNoTargets      = errors.New("no target peers selected")
	ErrRejected       = errors.New("remote control request rejected by peer")
	ErrConsentTimeout = errors.New("remote control request timed out waiting for consent")
	ErrSessionClosed  = errors.New("remote desktop session closed")
	ErrUnauthorized   = errors.New("remote peer identity check failed")
)

// NormalizeQualityPreset normalizes raw strings to a valid QualityPreset.
func NormalizeQualityPreset(raw string) QualityPreset {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "360p":
		return Quality360p
	case "480p":
		return Quality480p
	case "720p":
		return Quality720p
	case "1080p":
		return Quality1080p
	case "native", "original", "raw", "原画":
		return QualityNative
	default:
		return Quality1080p
	}
}

// NormalizeFPSPreset normalizes an FPS selection to one of the supported presets
// (30, 60, 90, 120, or 0 for Auto Max). Arbitrary positive values are clamped to [15, 240].
func NormalizeFPSPreset(fps int) int {
	if fps <= 0 {
		return FPSMax
	}
	if fps < 15 {
		return 15
	}
	if fps > 240 {
		return 240
	}
	return fps
}

// ResolveTargetFPS adapts the requested FPS to the host monitor's maximum
// supported refresh rate. When requested == FPSMax (0), it adopts hostMaxFPS.
// When requested > hostMaxFPS, clamped is true and hostMaxFPS is returned.
func ResolveTargetFPS(requested, hostMaxFPS int) (effective int, clamped bool) {
	if hostMaxFPS <= 0 {
		hostMaxFPS = 60
	}
	if hostMaxFPS < 15 {
		hostMaxFPS = 15
	}
	if hostMaxFPS > 240 {
		hostMaxFPS = 240
	}
	if requested <= 0 {
		return hostMaxFPS, false
	}
	if requested < 15 {
		requested = 15
	}
	if requested > hostMaxFPS {
		return hostMaxFPS, true
	}
	return requested, false
}

// ComputeTargetDimensions scales nativeW x nativeH down to preset while
// preserving aspect ratio, never upscaling above native dimensions, and
// rounding both dimensions to even integers (required by NV12/H.264).
func ComputeTargetDimensions(nativeW, nativeH int, preset QualityPreset) (width, height int) {
	if nativeW <= 0 {
		nativeW = 1920
	}
	if nativeH <= 0 {
		nativeH = 1080
	}
	alignEven := func(v int) int {
		v &^= 1
		if v < 16 {
			v = 16
		}
		return v
	}
	nativeW = alignEven(nativeW)
	nativeH = alignEven(nativeH)

	var maxShort int
	switch NormalizeQualityPreset(string(preset)) {
	case Quality360p:
		maxShort = 360
	case Quality480p:
		maxShort = 480
	case Quality720p:
		maxShort = 720
	case Quality1080p:
		maxShort = 1080
	case QualityNative:
		return nativeW, nativeH
	default:
		maxShort = 1080
	}

	shortSide := nativeH
	if nativeW < nativeH {
		shortSide = nativeW
	}
	if shortSide <= maxShort {
		return nativeW, nativeH
	}
	scale := float64(maxShort) / float64(shortSide)
	w := alignEven(int(float64(nativeW)*scale + 0.5))
	h := alignEven(int(float64(nativeH)*scale + 0.5))
	if w > nativeW {
		w = nativeW
	}
	if h > nativeH {
		h = nativeH
	}
	return w, h
}

// ComputeTargetBitrateBPS estimates an appropriate H.264 target bitrate in bits
// per second based on resolution, target FPS, and whether traffic traverses a
// relay rather than direct P2P.
func ComputeTargetBitrateBPS(width, height, fps int, preset QualityPreset, relayMode bool) int {
	if width <= 0 || height <= 0 {
		width, height = 1920, 1080
	}
	if fps <= 0 {
		fps = 60
	}
	// Base bitrate at 60fps scaled smoothly with pixel count and fps^0.65.
	pixels := float64(width * height)
	basePixels := float64(1920 * 1080)
	pixelRatio := pixels / basePixels
	if pixelRatio < 0.12 {
		pixelRatio = 0.12
	}
	fpsRatio := float64(fps) / 60.0
	if fpsRatio < 0.5 {
		fpsRatio = 0.5
	}
	// Sublinear FPS scaling: 120fps needs ~1.55x of 60fps bitrate, not 2x.
	fpsFactor := 0.45 + 0.55*fpsRatio

	baseMbps := 8.5
	switch NormalizeQualityPreset(string(preset)) {
	case Quality360p:
		baseMbps = 1.2 / pixelRatio // lands ~1.2 Mbps at 60fps
	case Quality480p:
		baseMbps = 2.0 / pixelRatio
	case Quality720p:
		baseMbps = 4.5 / pixelRatio
	case Quality1080p:
		baseMbps = 9.0
	case QualityNative:
		baseMbps = 14.0
	}
	bps := int(baseMbps * pixelRatio * fpsFactor * 1_000_000)
	if bps < 600_000 {
		bps = 600_000
	}
	maxBPS := 35_000_000
	if relayMode {
		// Protect VPS relay queues from saturating under relay fallback.
		maxBPS = 6_000_000
		if bps > maxBPS {
			bps = maxBPS
		}
	} else if bps > maxBPS {
		bps = maxBPS
	}
	return bps
}

// DisplayInfo describes the host's primary display geometry and max refresh rate.
type DisplayInfo struct {
	Width      int
	Height     int
	MaxFPS     int
	MonitorNum int
}

// StreamConfig carries requested streaming settings from controller to host.
type StreamConfig struct {
	Quality      QualityPreset `json:"quality"`
	FPS          int           `json:"fps"` // 30, 60, 90, 120, or 0 (Auto Max)
	ViewOnly     bool          `json:"view_only"`
	RelayMode    bool          `json:"relay_mode,omitempty"`
	BitrateKbps  int           `json:"bitrate_kbps,omitempty"` // 0 = auto
}

// Normalized returns a validated StreamConfig.
func (c StreamConfig) Normalized() StreamConfig {
	c.Quality = NormalizeQualityPreset(string(c.Quality))
	c.FPS = NormalizeFPSPreset(c.FPS)
	if c.BitrateKbps < 0 {
		c.BitrateKbps = 0
	}
	return c
}

// SessionStats holds real-time streaming and network metrics for the HUD overlay.
type SessionStats struct {
	RTTMs         float64   `json:"rtt_ms"`
	BitrateBPS    int64     `json:"bitrate_bps"`
	BytesPerSec   int64     `json:"bytes_per_sec"`
	CurrentFPS    float64   `json:"current_fps"`
	TargetFPS     int       `json:"target_fps"`
	RequestedFPS  int       `json:"requested_fps"`
	FPSClamped    bool      `json:"fps_clamped"`
	HostMaxFPS    int       `json:"host_max_fps"`
	PacketLossPct float64   `json:"packet_loss_pct"`
	NACKCount     uint64    `json:"nack_count"`
	KeyframeCount uint64    `json:"keyframe_count"`
	Width         int       `json:"width"`
	Height        int       `json:"height"`
	NativeWidth   int       `json:"native_width"`
	NativeHeight  int       `json:"native_height"`
	Quality       QualityPreset `json:"quality"`
	Codec         string    `json:"codec"`
	CaptureMode   string    `json:"capture_mode"`
	EncodeMs      float64   `json:"encode_ms"`
	DecodeMs      float64   `json:"decode_ms"`
	NetworkPath   string    `json:"network_path"` // "direct UDP" | "relay TCP/TLS" | "checking"
	ViewOnly      bool      `json:"view_only"`
	SecureDesktop bool      `json:"secure_desktop"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// SessionSnapshot is an immutable UI-friendly summary of one remote desktop session.
type SessionSnapshot struct {
	SessionID    string           `json:"session_id"`
	Direction    SessionDirection `json:"direction"`
	PeerID       string           `json:"peer_id"`
	PeerName     string           `json:"peer_name"`
	PeerIP       string           `json:"peer_ip"`
	State        SessionState     `json:"state"`
	AutoAccepted bool             `json:"auto_accepted"`
	ViewOnly     bool             `json:"view_only"`
	ReasonCode   string           `json:"reason_code,omitempty"`
	Error        string           `json:"error,omitempty"`
	Stats        SessionStats     `json:"stats"`
	StartedAt    time.Time        `json:"started_at"`
	UpdatedAt    time.Time        `json:"updated_at"`
}

// Clone returns a copy of SessionSnapshot.
func (s SessionSnapshot) Clone() SessionSnapshot {
	return s
}

// IncomingRequest is delivered to the host UI when a remote peer requests control.
type IncomingRequest struct {
	SessionID        string
	NetworkID        string
	SenderDeviceID   string
	SenderName       string
	SenderIP         string
	ReceiverDeviceID string
	Quality          QualityPreset
	FPS              int
	ViewOnly         bool
}

// BatchConnectResult reports the outcome of one peer in a batch control request.
type BatchConnectResult struct {
	Peer       clientapi.Device
	SessionID  string
	Session    *ClientSession
	State      SessionState
	ReasonCode string
	Error      error
}

// PeerContext mirrors live TLAN mesh membership & network path state.
type PeerContext struct {
	Connected      bool
	NetworkID      string
	LocalDeviceID  string
	LocalName      string
	LocalVirtualIP string
	Peers          []clientapi.Device
	PeerPaths      map[string]string // deviceID -> "direct UDP" | "relay TCP/TLS" | "checking"
}

// Clone returns a deep copy of PeerContext.
func (p PeerContext) Clone() PeerContext {
	out := p
	if len(p.Peers) > 0 {
		out.Peers = make([]clientapi.Device, len(p.Peers))
		for i, peer := range p.Peers {
			cp := peer
			cp.InstalledPlugins = append([]string(nil), peer.InstalledPlugins...)
			out.Peers[i] = cp
		}
	}
	if len(p.PeerPaths) > 0 {
		out.PeerPaths = make(map[string]string, len(p.PeerPaths))
		for k, v := range p.PeerPaths {
			out.PeerPaths[k] = v
		}
	}
	return out
}

// DecodedFrame represents a decoded BGRA (top-down, 4 bytes/pixel) frame ready
// for D3D11 or GDI presentation in the remote viewer window.
type DecodedFrame struct {
	FrameID   uint32
	Width     int
	Height    int
	Stride    int    // bytes per row (>= Width*4)
	BGRA      []byte // B, G, R, A pixel order
	Codec     string
	DecodeMs  float64
	EncodeMs  float64
	Timestamp time.Time
}

// Package pluginsdk implements TLAN's out-of-process plugin JSON-RPC 2.0 SDK
// over LSP-style Content-Length framed stdio streams.
//
// Third-party plugins (Go, Rust, C++, etc.) communicate with TLAN over stdin/stdout
// for control-plane lifecycle, peer context updates, UI actions, and consent prompts,
// while binding high-bandwidth data planes (file transfer, future Remote Desktop)
// directly to TLAN's WireGuard virtual IP.
package pluginsdk

import (
	"encoding/json"
	"fmt"
)

const (
	// APIVersion is the TLAN plugin JSON-RPC protocol version.
	APIVersion = 1

	// SDKVersion identifies the pluginsdk specification version implemented by this package.
	SDKVersion = "1.0.0"

	// MaxFrameSize bounds a single JSON-RPC frame body to 4 MiB.
	MaxFrameSize = 4 * 1024 * 1024

	// JSONRPCVersion is the JSON-RPC protocol tag.
	JSONRPCVersion = "2.0"

	// Host -> Plugin RPC methods.
	MethodInitialize    = "plugin/initialize"
	MethodContextUpdate = "plugin/contextUpdate"
	MethodInvokeAction  = "plugin/invokeAction"
	MethodShutdown      = "plugin/shutdown"

	// Plugin -> Host RPC methods / notifications.
	MethodHostRequestConsent = "host/requestConsent"
	MethodHostNotify         = "host/notify"
	MethodHostProgress       = "host/progress"

	// Consent decisions returned by host/requestConsent.
	ConsentAccept      = "accept"
	ConsentAcceptTrust = "accept_trust"
	ConsentReject      = "reject"

	// Standard JSON-RPC 2.0 error codes.
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// RPCMessage is a generic JSON-RPC 2.0 envelope supporting requests,
// notifications, and responses over a bidirectional transport.
type RPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// PortSpec describes a virtual-LAN port opened by a plugin.
type PortSpec struct {
	Proto string `json:"proto"` // "tcp" | "udp"
	Port  uint16 `json:"port"`
	Name  string `json:"name"`
}

// PeerInfo summarizes a channel peer visible to plugins.
type PeerInfo struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	VirtualIP        string   `json:"virtual_ip"`
	Online           bool     `json:"online"`
	InstalledPlugins []string `json:"installed_plugins,omitempty"`
}

// InitializeParams is sent by the host via plugin/initialize right after launch.
type InitializeParams struct {
	APIVersion  int    `json:"api_version"`
	HostVersion string `json:"host_version"`
	PluginDir   string `json:"plugin_dir"`
	DataDir     string `json:"data_dir"`
	NetworkID   string `json:"network_id,omitempty"`
	DeviceID    string `json:"device_id,omitempty"`
	VirtualIP   string `json:"virtual_ip,omitempty"`
}

// InitializeResult is returned by a plugin from plugin/initialize.
type InitializeResult struct {
	OK              bool       `json:"ok"`
	PluginVersion   string     `json:"plugin_version,omitempty"`
	SDKVersion      string     `json:"sdk_version,omitempty"`
	ManifestVersion string     `json:"manifest_version,omitempty"`
	Capabilities    []string   `json:"capabilities,omitempty"`
	ListenPorts     []PortSpec `json:"listen_ports,omitempty"`
}

// ContextUpdateParams delivers updated TLAN mesh connection and peer state.
type ContextUpdateParams struct {
	Connected      bool       `json:"connected"`
	NetworkID      string     `json:"network_id,omitempty"`
	LocalDeviceID  string     `json:"local_device_id,omitempty"`
	LocalName      string     `json:"local_name,omitempty"`
	LocalVirtualIP string     `json:"local_virtual_ip,omitempty"`
	Peers          []PeerInfo `json:"peers,omitempty"`
}

// InvokeActionParams triggers a manifest-declared UI action inside a plugin.
type InvokeActionParams struct {
	ActionID        string          `json:"action_id"`
	TargetDeviceIDs []string        `json:"target_device_ids,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
}

// ActionResult reports the per-peer outcome of an invoked plugin action.
type ActionResult struct {
	OK      bool            `json:"ok"`
	Message string          `json:"message,omitempty"`
	Error   string          `json:"error,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// InvokeActionResult is returned by plugin/invokeAction.
type InvokeActionResult struct {
	OK      bool                    `json:"ok"`
	Results map[string]ActionResult `json:"results,omitempty"`
	Message string                  `json:"message,omitempty"`
	Error   string                  `json:"error,omitempty"`
}

// ShutdownParams is sent by the host via plugin/shutdown.
type ShutdownParams struct{}

// ShutdownResult is returned by plugin/shutdown.
type ShutdownResult struct {
	OK bool `json:"ok"`
}

// ConsentRequest asks the TLAN host to show an interactive user consent dialog
// (e.g., incoming file transfer or future incoming remote desktop control).
type ConsentRequest struct {
	Title      string `json:"title"`
	Message    string `json:"message"`
	PeerID     string `json:"peer_id,omitempty"`
	PeerName   string `json:"peer_name,omitempty"`
	PeerIP     string `json:"peer_ip,omitempty"`
	Details    string `json:"details,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// ConsentResponse carries the user's consent decision back to the plugin.
type ConsentResponse struct {
	Decision string `json:"decision"` // "accept" | "accept_trust" | "reject"
}

// NotifyParams asks the TLAN host to surface a user notification.
type NotifyParams struct {
	Level   string `json:"level"` // "info" | "success" | "warn" | "error"
	Title   string `json:"title"`
	Message string `json:"message"`
}

// ProgressParams reports live plugin transfer/task progress to the host UI.
type ProgressParams struct {
	TaskID     string `json:"task_id"`
	PeerID     string `json:"peer_id,omitempty"`
	Phase      string `json:"phase,omitempty"`
	BytesDone  int64  `json:"bytes_done"`
	BytesTotal int64  `json:"bytes_total"`
	SpeedBPS   int64  `json:"speed_bps,omitempty"`
	Done       bool   `json:"done,omitempty"`
	Error      string `json:"error,omitempty"`
}

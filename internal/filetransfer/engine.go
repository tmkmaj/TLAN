package filetransfer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

// EngineOptions configures the built-in file transfer Engine.
type EngineOptions struct {
	// ConfigPath overrides the path to config.json (defaults to <dataDir>/config.json when enabled).
	ConfigPath string

	// ListenPort sets the virtual-IP TCP port (default 19420).
	ListenPort int

	// ListenAddr explicitly overrides the TCP bind address (e.g. "127.0.0.1:0" in tests).
	// In production leave empty so Engine binds strictly to <LocalVirtualIP>:<ListenPort>.
	ListenAddr string

	// DialPort sets the destination TCP port on peers (default 19420).
	DialPort int

	// PeerAddrResolver optionally resolves a peer's TCP address (for tests).
	// Default: net.JoinHostPort(peer.VirtualIP, strconv.Itoa(DialPort)).
	PeerAddrResolver func(peer clientapi.Device) string

	IOTimeout          time.Duration
	ConsentTimeout     time.Duration
	DialTimeout        time.Duration
	MaxConcurrentSends int

	OnIncomingOffer func(ctx context.Context, offer IncomingOffer) (Decision, error)
	OnProgress      func(snapshot TransferSnapshot)
	OnTransferDone  func(snapshot TransferSnapshot)
}

type activeTransfer struct {
	snapshot TransferSnapshot
	cancel   context.CancelFunc
}

// Engine implements the built-in TLAN "file-transfer" plugin (plugins.BuiltinPlugin).
// It listens strictly on <localVirtualIP>:19420 while enabled & connected, enforces
// sender IP-to-DeviceID authentication, supports consent + auto-accept allowlist,
// and fans out multi-recipient transfers concurrently.
type Engine struct {
	opts EngineOptions

	mu         sync.RWMutex
	enabled    bool
	configPath string
	config     Config
	peerCtx    PeerContext

	listenMu   sync.Mutex
	listener   net.Listener
	boundAddr  string
	listenHost string
	connWG     sync.WaitGroup

	savePathMu sync.Mutex

	transfersMu sync.RWMutex
	transfers   map[string]*activeTransfer
	order       []string
}

// NewEngine creates a disabled File Transfer Engine. It does not bind any port
// until enabled via Enable() (called by plugins.Manager when the user installs
// or enables "file-transfer").
func NewEngine(opts EngineOptions) (*Engine, error) {
	if opts.ListenPort <= 0 {
		opts.ListenPort = DefaultPort
	}
	if opts.DialPort <= 0 {
		opts.DialPort = DefaultPort
	}
	if opts.IOTimeout <= 0 {
		opts.IOTimeout = DefaultIOTimeout
	}
	if opts.ConsentTimeout <= 0 {
		opts.ConsentTimeout = DefaultConsentTimeout
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultDialTimeout
	}
	if opts.MaxConcurrentSends <= 0 {
		opts.MaxConcurrentSends = MaxConcurrentPeerSends
	}

	cfg := DefaultConfig()
	if strings.TrimSpace(opts.ConfigPath) != "" {
		loaded, err := LoadConfig(opts.ConfigPath)
		if err != nil {
			return nil, err
		}
		cfg = loaded
	}

	return &Engine{
		opts:       opts,
		configPath: strings.TrimSpace(opts.ConfigPath),
		config:     cfg,
		transfers:  make(map[string]*activeTransfer),
	}, nil
}

// ID returns core.PluginIDFileTransfer ("file-transfer").
func (e *Engine) ID() string {
	return core.PluginIDFileTransfer
}

// Enable implements plugins.BuiltinPlugin. It loads config.json from dataDir
// (if no explicit ConfigPath was provided), activates the engine, and starts the
// TCP listener if Mesh is currently connected.
func (e *Engine) Enable(_ context.Context, dataDir string, runtimeCtx pluginsdk.ContextUpdateParams) error {
	e.mu.Lock()
	if e.configPath == "" && strings.TrimSpace(dataDir) != "" {
		e.configPath = filepath.Join(dataDir, "config.json")
	}
	cfgPath := e.configPath
	e.mu.Unlock()

	if cfgPath != "" {
		if loaded, err := LoadConfig(cfgPath); err == nil {
			e.mu.Lock()
			e.config = loaded
			e.mu.Unlock()
		}
	}

	e.mu.Lock()
	e.enabled = true
	if runtimeCtx.Connected || runtimeCtx.LocalVirtualIP != "" || runtimeCtx.LocalDeviceID != "" || len(runtimeCtx.Peers) > 0 {
		e.peerCtx = peerContextFromSDK(runtimeCtx)
	}
	e.mu.Unlock()

	return e.reconcileListener()
}

// Disable implements plugins.BuiltinPlugin. It immediately closes the TCP listener
// and cancels any in-flight transfers.
func (e *Engine) Disable(_ context.Context) error {
	e.mu.Lock()
	e.enabled = false
	e.mu.Unlock()

	e.cancelAllTransfers()
	err := e.stopListener()
	e.connWG.Wait()
	return err
}

// Close shuts down the engine cleanly.
func (e *Engine) Close() error {
	return e.Disable(context.Background())
}

// UpdateContext implements plugins.BuiltinPlugin, updating the live peer directory
// and reconciling the virtual-IP TCP listener.
func (e *Engine) UpdateContext(_ context.Context, runtimeCtx pluginsdk.ContextUpdateParams) error {
	return e.SetPeerContext(peerContextFromSDK(runtimeCtx))
}

// SetPeerContext updates the live virtual-LAN identity and peer directory directly.
// When enabled, the TCP listener binds strictly to <LocalVirtualIP>:<ListenPort>
// (or opts.ListenAddr in tests) while Connected is true, and closes on disconnect.
func (e *Engine) SetPeerContext(peerCtx PeerContext) error {
	e.mu.Lock()
	e.peerCtx = peerCtx.Clone()
	e.mu.Unlock()
	return e.reconcileListener()
}

// IsEnabled reports whether the file-transfer plugin is currently enabled.
func (e *Engine) IsEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.enabled
}

// ListenAddr returns the currently bound TCP address, or "" when not listening.
func (e *Engine) ListenAddr() string {
	e.listenMu.Lock()
	defer e.listenMu.Unlock()
	return e.boundAddr
}

// Config returns a copy of the current file-transfer configuration.
func (e *Engine) Config() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.Clone()
}

// UpdateConfig validates, applies, and persists a new file-transfer configuration.
func (e *Engine) UpdateConfig(cfg Config) error {
	norm := cfg.Normalized()
	e.mu.Lock()
	cfgPath := e.configPath
	e.config = norm
	e.mu.Unlock()
	return SaveConfig(cfgPath, norm)
}

// SetSaveDir updates and persists the default download directory.
func (e *Engine) SetSaveDir(dir string) error {
	cfg := e.Config()
	cfg.SaveDir = dir
	return e.UpdateConfig(cfg)
}

// SetAutoAccept updates and persists both the master AutoAcceptEnabled toggle
// and the AutoAcceptDeviceIDs allowlist.
func (e *Engine) SetAutoAccept(enabled bool, deviceIDs []string) error {
	cfg := e.Config()
	cfg.AutoAcceptEnabled = enabled
	cfg.AutoAcceptDeviceIDs = deviceIDs
	return e.UpdateConfig(cfg)
}

// AddAutoAcceptDevice adds deviceID to AutoAcceptDeviceIDs and persists config.json.
func (e *Engine) AddAutoAcceptDevice(deviceID string) error {
	cfg := e.Config().WithAddedAutoAcceptDevice(deviceID)
	return e.UpdateConfig(cfg)
}

// RemoveAutoAcceptDevice removes deviceID from AutoAcceptDeviceIDs and persists config.json.
func (e *Engine) RemoveAutoAcceptDevice(deviceID string) error {
	cfg := e.Config().WithRemovedAutoAcceptDevice(deviceID)
	return e.UpdateConfig(cfg)
}

// SetCallbacks updates UI callback handlers after engine construction.
func (e *Engine) SetCallbacks(
	onOffer func(ctx context.Context, offer IncomingOffer) (Decision, error),
	onProgress func(snapshot TransferSnapshot),
	onDone func(snapshot TransferSnapshot),
) {
	e.mu.Lock()
	e.opts.OnIncomingOffer = onOffer
	e.opts.OnProgress = onProgress
	e.opts.OnTransferDone = onDone
	e.mu.Unlock()
}

// Cancel requests cancellation of an active transfer by TransferID.
func (e *Engine) Cancel(transferID string) bool {
	e.transfersMu.RLock()
	t, ok := e.transfers[transferID]
	var cancel context.CancelFunc
	if ok && !t.snapshot.IsTerminal() {
		cancel = t.cancel
	}
	e.transfersMu.RUnlock()
	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// Transfers returns all recorded transfers sorted newest first.
func (e *Engine) Transfers() []TransferSnapshot {
	e.transfersMu.RLock()
	defer e.transfersMu.RUnlock()
	out := make([]TransferSnapshot, 0, len(e.order))
	for i := len(e.order) - 1; i >= 0; i-- {
		if t, ok := e.transfers[e.order[i]]; ok {
			out = append(out, t.snapshot.Clone())
		}
	}
	return out
}

// GetTransfer returns the latest snapshot for transferID.
func (e *Engine) GetTransfer(transferID string) (TransferSnapshot, bool) {
	e.transfersMu.RLock()
	defer e.transfersMu.RUnlock()
	t, ok := e.transfers[transferID]
	if !ok {
		return TransferSnapshot{}, false
	}
	return t.snapshot.Clone(), true
}

// ClearFinishedTransfers removes completed, rejected, canceled, and failed rows.
func (e *Engine) ClearFinishedTransfers() {
	e.transfersMu.Lock()
	defer e.transfersMu.Unlock()
	remaining := make([]string, 0, len(e.order))
	for _, id := range e.order {
		t, ok := e.transfers[id]
		if !ok {
			continue
		}
		if t.snapshot.IsTerminal() {
			delete(e.transfers, id)
			continue
		}
		remaining = append(remaining, id)
	}
	e.order = remaining
}

func (e *Engine) reconcileListener() error {
	e.mu.RLock()
	enabled := e.enabled
	peerCtx := e.peerCtx
	explicitAddr := strings.TrimSpace(e.opts.ListenAddr)
	port := e.opts.ListenPort
	e.mu.RUnlock()

	shouldListen := enabled && (peerCtx.Connected || explicitAddr != "")
	if !shouldListen {
		return e.stopListener()
	}

	targetAddr := explicitAddr
	if targetAddr == "" {
		ip := strings.TrimSpace(peerCtx.LocalVirtualIP)
		if ip == "" {
			return e.stopListener()
		}
		targetAddr = net.JoinHostPort(ip, strconv.Itoa(port))
	}

	e.listenMu.Lock()
	if e.listener != nil && e.listenHost == targetAddr {
		e.listenMu.Unlock()
		return nil
	}
	old := e.listener
	e.listener = nil
	e.boundAddr = ""
	e.listenHost = ""
	e.listenMu.Unlock()

	if old != nil {
		_ = old.Close()
	}

	ln, err := net.Listen("tcp", targetAddr)
	if err != nil {
		return fmt.Errorf("listen file-transfer on %s: %w", targetAddr, err)
	}

	e.listenMu.Lock()
	// Re-check enabled state in case Disable() raced while opening the socket.
	e.mu.RLock()
	stillEnabled := e.enabled
	e.mu.RUnlock()
	if !stillEnabled {
		e.listenMu.Unlock()
		_ = ln.Close()
		return nil
	}
	e.listener = ln
	e.boundAddr = ln.Addr().String()
	e.listenHost = targetAddr
	e.listenMu.Unlock()

	go e.acceptLoop(ln)
	return nil
}

func (e *Engine) stopListener() error {
	e.listenMu.Lock()
	ln := e.listener
	e.listener = nil
	e.boundAddr = ""
	e.listenHost = ""
	e.listenMu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (e *Engine) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient error or listener closed.
			e.listenMu.Lock()
			active := e.listener == ln
			e.listenMu.Unlock()
			if !active {
				return
			}
			continue
		}
		e.connWG.Add(1)
		go func(c net.Conn) {
			defer e.connWG.Done()
			defer c.Close()
			e.handleIncomingConn(c)
		}(conn)
	}
}

func (e *Engine) registerTransfer(snapshot TransferSnapshot, cancel context.CancelFunc) {
	now := time.Now().UTC()
	if snapshot.StartedAt.IsZero() {
		snapshot.StartedAt = now
	}
	snapshot.UpdatedAt = now

	e.transfersMu.Lock()
	e.transfers[snapshot.TransferID] = &activeTransfer{
		snapshot: snapshot.Clone(),
		cancel:   cancel,
	}
	e.order = append(e.order, snapshot.TransferID)
	e.transfersMu.Unlock()

	e.emitProgress(snapshot)
}

func (e *Engine) updateTransfer(transferID string, mutate func(*TransferSnapshot)) (TransferSnapshot, bool) {
	e.transfersMu.Lock()
	t, ok := e.transfers[transferID]
	if !ok {
		e.transfersMu.Unlock()
		return TransferSnapshot{}, false
	}
	mutate(&t.snapshot)
	t.snapshot.UpdatedAt = time.Now().UTC()
	snap := t.snapshot.Clone()
	e.transfersMu.Unlock()
	return snap, true
}

func (e *Engine) emitProgress(snapshot TransferSnapshot) {
	e.mu.RLock()
	cb := e.opts.OnProgress
	e.mu.RUnlock()
	if cb != nil {
		cb(snapshot.Clone())
	}
}

func (e *Engine) emitDone(snapshot TransferSnapshot) {
	e.emitProgress(snapshot)
	e.mu.RLock()
	cb := e.opts.OnTransferDone
	e.mu.RUnlock()
	if cb != nil {
		cb(snapshot.Clone())
	}
}

func (e *Engine) cancelAllTransfers() {
	e.transfersMu.RLock()
	var cancels []context.CancelFunc
	for _, t := range e.transfers {
		if !t.snapshot.IsTerminal() && t.cancel != nil {
			cancels = append(cancels, t.cancel)
		}
	}
	e.transfersMu.RUnlock()
	for _, c := range cancels {
		c()
	}
}

func (e *Engine) peerAddress(peer clientapi.Device) string {
	e.mu.RLock()
	resolver := e.opts.PeerAddrResolver
	dialPort := e.opts.DialPort
	e.mu.RUnlock()
	if resolver != nil {
		return resolver(peer)
	}
	return net.JoinHostPort(strings.TrimSpace(peer.VirtualIP), strconv.Itoa(dialPort))
}

func peerContextFromSDK(p pluginsdk.ContextUpdateParams) PeerContext {
	peers := make([]clientapi.Device, 0, len(p.Peers))
	for _, item := range p.Peers {
		peers = append(peers, clientapi.Device{
			ID:               item.ID,
			Name:             item.Name,
			VirtualIP:        item.VirtualIP,
			Online:           item.Online,
			InstalledPlugins: append([]string(nil), item.InstalledPlugins...),
		})
	}
	sort.Slice(peers, func(i, j int) bool {
		return peers[i].ID < peers[j].ID
	})
	return PeerContext{
		Connected:      p.Connected,
		NetworkID:      p.NetworkID,
		LocalDeviceID:  p.LocalDeviceID,
		LocalName:      p.LocalName,
		LocalVirtualIP: p.LocalVirtualIP,
		Peers:          peers,
	}
}

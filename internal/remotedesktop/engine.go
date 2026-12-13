package remotedesktop

import (
	"context"
	"crypto/rand"
	"encoding/binary"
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

// EngineOptions configures the built-in Remote Desktop Engine.
type EngineOptions struct {
	// ConfigPath overrides <dataDir>/config.json.
	ConfigPath string

	// ControlPort / MediaPort override default 19430/tcp and 19431/udp.
	ControlPort int
	MediaPort   int

	// ListenControlAddr / ListenMediaAddr explicitly override bind addresses
	// (e.g. "127.0.0.1:0" in tests). Production leaves both empty so Engine binds
	// strictly to <LocalVirtualIP>:<ControlPort> and <LocalVirtualIP>:<MediaPort>.
	ListenControlAddr string
	ListenMediaAddr   string

	// DialControlPort overrides destination TCP port on peers (default 19430).
	DialControlPort int

	// PeerControlAddrResolver optionally resolves a peer's TCP address (for tests).
	PeerControlAddrResolver func(peer clientapi.Device) string

	// LocalMediaBindHost optionally overrides the local UDP bind IP for outgoing
	// client sessions (defaults to LocalVirtualIP, or 127.0.0.1 in loopback tests).
	LocalMediaBindHost string

	// Factory injects platform capture/codec/input backends (defaults to OS backend).
	Factory PlatformFactory

	IOTimeout                time.Duration
	ConsentTimeout           time.Duration
	DialTimeout              time.Duration
	ControlHeartbeatInterval time.Duration
	ControlReadTimeout       time.Duration

	OnIncomingRequest func(ctx context.Context, req IncomingRequest) (Decision, error)
	OnSessionUpdated  func(snapshot SessionSnapshot)
	OnIncomingChanged func(activeIncoming []SessionSnapshot)
}

type trackedSession struct {
	snapshot SessionSnapshot
	client   *ClientSession
	host     *hostSession
	cancel   context.CancelFunc
}

// Engine implements the built-in TLAN "remote-desktop" plugin (plugins.BuiltinPlugin).
// It binds strictly to <localVirtualIP>:19430/tcp and <localVirtualIP>:19431/udp
// while enabled & connected, enforces sender IP-to-DeviceID authentication,
// supports consent + independent auto-accept allowlist, batch outgoing requests,
// dynamic resolution/FPS hot-switching, and live network telemetry.
type Engine struct {
	opts    EngineOptions
	factory PlatformFactory

	mu         sync.RWMutex
	enabled    bool
	configPath string
	config     Config
	peerCtx    PeerContext

	listenMu      sync.Mutex
	tcpListener   net.Listener
	udpConn       *net.UDPConn
	boundTCPAddr  string
	boundUDPAddr  string
	listenHostKey string
	connWG        sync.WaitGroup

	hostByTagMu sync.RWMutex
	hostByTag   map[uint64]*hostSession

	sessionsMu sync.RWMutex
	sessions   map[string]*trackedSession
	order      []string
}

// NewEngine creates a disabled Remote Desktop Engine. It binds no ports until
// Enable() is invoked when the user installs/enables "remote-desktop".
func NewEngine(opts EngineOptions) (*Engine, error) {
	if opts.ControlPort <= 0 {
		opts.ControlPort = DefaultControlPort
	}
	if opts.MediaPort <= 0 {
		opts.MediaPort = DefaultMediaPort
	}
	if opts.DialControlPort <= 0 {
		opts.DialControlPort = DefaultControlPort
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
	if opts.ControlHeartbeatInterval <= 0 {
		opts.ControlHeartbeatInterval = DefaultControlHeartbeatInterval
	}
	if opts.ControlReadTimeout <= 0 {
		opts.ControlReadTimeout = DefaultControlReadTimeout
	}

	factory := opts.Factory
	if factory == nil {
		factory = NewDefaultPlatformFactory()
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
		factory:    factory,
		configPath: strings.TrimSpace(opts.ConfigPath),
		config:     cfg,
		hostByTag:  make(map[uint64]*hostSession),
		sessions:   make(map[string]*trackedSession),
	}, nil
}

// ID returns core.PluginIDRemoteDesktop ("remote-desktop").
func (e *Engine) ID() string {
	return core.PluginIDRemoteDesktop
}

// DisplayInfo reports this machine's primary display resolution and max refresh rate.
func (e *Engine) DisplayInfo() DisplayInfo {
	if e == nil || e.factory == nil {
		return DisplayInfo{Width: 1920, Height: 1080, MaxFPS: 60, MonitorNum: 1}
	}
	return e.factory.DisplayInfo()
}

// Enable implements plugins.BuiltinPlugin.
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
		existingPaths := e.peerCtx.PeerPaths
		pCtx := peerContextFromSDK(runtimeCtx)
		pCtx.PeerPaths = existingPaths
		e.peerCtx = pCtx
	}
	e.mu.Unlock()

	return e.reconcileListeners()
}

// Disable implements plugins.BuiltinPlugin. Closes listeners and disconnects all sessions.
func (e *Engine) Disable(_ context.Context) error {
	e.mu.Lock()
	e.enabled = false
	e.mu.Unlock()

	e.disconnectAll(ReasonPluginDisabled)
	err := e.stopListeners()
	e.connWG.Wait()
	return err
}

// Close shuts down the engine cleanly.
func (e *Engine) Close() error {
	return e.Disable(context.Background())
}

// UpdateContext implements plugins.BuiltinPlugin.
func (e *Engine) UpdateContext(_ context.Context, runtimeCtx pluginsdk.ContextUpdateParams) error {
	e.mu.Lock()
	existingPaths := e.peerCtx.PeerPaths
	pCtx := peerContextFromSDK(runtimeCtx)
	pCtx.PeerPaths = existingPaths
	e.peerCtx = pCtx
	e.mu.Unlock()
	return e.reconcileListeners()
}

// SetPeerContext updates virtual-LAN identity, peers, and P2P/Relay path states.
func (e *Engine) SetPeerContext(peerCtx PeerContext) error {
	e.mu.Lock()
	e.peerCtx = peerCtx.Clone()
	e.mu.Unlock()

	// Propagate live P2P / Relay path status into active outgoing sessions so the
	// HUD reflects transitions immediately.
	if len(peerCtx.PeerPaths) > 0 {
		e.sessionsMu.RLock()
		clients := make([]*ClientSession, 0, len(e.sessions))
		for _, s := range e.sessions {
			if s.client != nil && !s.snapshot.State.IsTerminal() {
				clients = append(clients, s.client)
			}
		}
		e.sessionsMu.RUnlock()
		for _, c := range clients {
			if path, ok := peerCtx.PeerPaths[c.PeerID()]; ok {
				c.UpdateNetworkPath(path)
			}
		}
	}

	return e.reconcileListeners()
}

// UpdatePeerPaths updates only the per-peer network path map ("direct UDP" / "relay TCP/TLS").
func (e *Engine) UpdatePeerPaths(paths map[string]string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	cp := make(map[string]string, len(paths))
	for k, v := range paths {
		cp[k] = v
	}
	e.peerCtx.PeerPaths = cp
	e.mu.Unlock()

	e.sessionsMu.RLock()
	clients := make([]*ClientSession, 0, len(e.sessions))
	for _, s := range e.sessions {
		if s.client != nil && !s.snapshot.State.IsTerminal() {
			clients = append(clients, s.client)
		}
	}
	e.sessionsMu.RUnlock()
	for _, c := range clients {
		if path, ok := cp[c.PeerID()]; ok {
			c.UpdateNetworkPath(path)
		}
	}
}

// IsEnabled reports whether remote-desktop is currently enabled.
func (e *Engine) IsEnabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.enabled
}

// ListenControlAddr returns the bound TCP control address, or "" when offline.
func (e *Engine) ListenControlAddr() string {
	e.listenMu.Lock()
	defer e.listenMu.Unlock()
	return e.boundTCPAddr
}

// ListenMediaAddr returns the bound UDP media address, or "" when offline.
func (e *Engine) ListenMediaAddr() string {
	e.listenMu.Lock()
	defer e.listenMu.Unlock()
	return e.boundUDPAddr
}

// ListenMediaPort returns the bound UDP port number, or 0 when offline.
func (e *Engine) ListenMediaPort() int {
	e.listenMu.Lock()
	defer e.listenMu.Unlock()
	if e.udpConn == nil {
		return 0
	}
	if ua, ok := e.udpConn.LocalAddr().(*net.UDPAddr); ok {
		return ua.Port
	}
	return 0
}

// Config returns a deep copy of the remote-desktop configuration.
func (e *Engine) Config() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config.Clone()
}

// UpdateConfig validates, applies, and persists a new configuration.
func (e *Engine) UpdateConfig(cfg Config) error {
	norm := cfg.Normalized()
	e.mu.Lock()
	cfgPath := e.configPath
	e.config = norm
	e.mu.Unlock()
	return SaveConfig(cfgPath, norm)
}

// SetAutoAccept updates and persists both the AutoAccept toggle and allowlist.
func (e *Engine) SetAutoAccept(enabled bool, deviceIDs []string) error {
	cfg := e.Config()
	cfg.AutoAcceptEnabled = enabled
	cfg.AutoAcceptDeviceIDs = deviceIDs
	return e.UpdateConfig(cfg)
}

// SetCallbacks updates UI callbacks after engine construction.
func (e *Engine) SetCallbacks(
	onRequest func(ctx context.Context, req IncomingRequest) (Decision, error),
	onSessionUpdated func(snapshot SessionSnapshot),
	onIncomingChanged func(activeIncoming []SessionSnapshot),
) {
	e.mu.Lock()
	e.opts.OnIncomingRequest = onRequest
	e.opts.OnSessionUpdated = onSessionUpdated
	e.opts.OnIncomingChanged = onIncomingChanged
	e.mu.Unlock()
}

// Sessions returns all tracked sessions (newest first).
func (e *Engine) Sessions() []SessionSnapshot {
	e.sessionsMu.RLock()
	defer e.sessionsMu.RUnlock()
	out := make([]SessionSnapshot, 0, len(e.order))
	for i := len(e.order) - 1; i >= 0; i-- {
		if s, ok := e.sessions[e.order[i]]; ok {
			out = append(out, s.snapshot.Clone())
		}
	}
	return out
}

// ActiveIncomingSessions returns all currently connected incoming host sessions
// (used to drive the host-side "正在被 XXX 控制" floating banner).
func (e *Engine) ActiveIncomingSessions() []SessionSnapshot {
	e.sessionsMu.RLock()
	defer e.sessionsMu.RUnlock()
	var out []SessionSnapshot
	for _, id := range e.order {
		if s, ok := e.sessions[id]; ok && s.snapshot.Direction == DirectionIncoming && s.snapshot.State == StateConnected {
			out = append(out, s.snapshot.Clone())
		}
	}
	return out
}

// ActiveClientSessions returns all currently active outgoing *ClientSession instances.
func (e *Engine) ActiveClientSessions() []*ClientSession {
	e.sessionsMu.RLock()
	defer e.sessionsMu.RUnlock()
	var out []*ClientSession
	for _, id := range e.order {
		if s, ok := e.sessions[id]; ok && s.client != nil && !s.snapshot.State.IsTerminal() {
			out = append(out, s.client)
		}
	}
	return out
}

// ClientSessionByID looks up an outgoing *ClientSession by session ID.
func (e *Engine) ClientSessionByID(sessionID string) *ClientSession {
	e.sessionsMu.RLock()
	defer e.sessionsMu.RUnlock()
	if s, ok := e.sessions[sessionID]; ok {
		return s.client
	}
	return nil
}

// DisconnectSession disconnects one session (incoming or outgoing) by ID.
func (e *Engine) DisconnectSession(sessionID, reasonCode string) bool {
	e.sessionsMu.RLock()
	s, ok := e.sessions[sessionID]
	var (
		client *ClientSession
		host   *hostSession
		cancel context.CancelFunc
	)
	if ok {
		client = s.client
		host = s.host
		cancel = s.cancel
	}
	e.sessionsMu.RUnlock()
	if !ok {
		return false
	}
	if reasonCode == "" {
		reasonCode = ReasonUserClosed
	}
	if client != nil {
		client.Disconnect(reasonCode)
		return true
	}
	if host != nil {
		host.disconnect(reasonCode)
		return true
	}
	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// DisconnectAllIncoming terminates all active incoming host sessions (e.g.
// triggered by the host banner Disconnect button or Ctrl+Alt+Pause emergency key).
func (e *Engine) DisconnectAllIncoming(reasonCode string) int {
	if reasonCode == "" {
		reasonCode = ReasonHostDisconnected
	}
	e.sessionsMu.RLock()
	var hosts []*hostSession
	var cancels []context.CancelFunc
	for _, s := range e.sessions {
		if s.snapshot.Direction == DirectionIncoming && !s.snapshot.State.IsTerminal() {
			if s.host != nil {
				hosts = append(hosts, s.host)
			} else if s.cancel != nil {
				cancels = append(cancels, s.cancel)
			}
		}
	}
	e.sessionsMu.RUnlock()
	for _, h := range hosts {
		h.disconnect(reasonCode)
	}
	for _, c := range cancels {
		c()
	}
	return len(hosts) + len(cancels)
}

// ClearFinishedSessions removes terminal sessions from the history table.
func (e *Engine) ClearFinishedSessions() {
	e.sessionsMu.Lock()
	remaining := make([]string, 0, len(e.order))
	for _, id := range e.order {
		s, ok := e.sessions[id]
		if !ok {
			continue
		}
		if s.snapshot.State.IsTerminal() {
			delete(e.sessions, id)
			continue
		}
		remaining = append(remaining, id)
	}
	e.order = remaining
	e.sessionsMu.Unlock()
}

func (e *Engine) disconnectAll(reasonCode string) {
	e.sessionsMu.RLock()
	var clients []*ClientSession
	var hosts []*hostSession
	var cancels []context.CancelFunc
	for _, s := range e.sessions {
		if s.snapshot.State.IsTerminal() {
			continue
		}
		if s.client != nil {
			clients = append(clients, s.client)
		} else if s.host != nil {
			hosts = append(hosts, s.host)
		} else if s.cancel != nil {
			cancels = append(cancels, s.cancel)
		}
	}
	e.sessionsMu.RUnlock()
	for _, c := range clients {
		c.Disconnect(reasonCode)
	}
	for _, h := range hosts {
		h.disconnect(reasonCode)
	}
	for _, c := range cancels {
		c()
	}
}

func (e *Engine) reconcileListeners() error {
	e.mu.RLock()
	enabled := e.enabled
	peerCtx := e.peerCtx
	explicitTCP := strings.TrimSpace(e.opts.ListenControlAddr)
	explicitUDP := strings.TrimSpace(e.opts.ListenMediaAddr)
	tcpPort := e.opts.ControlPort
	udpPort := e.opts.MediaPort
	e.mu.RUnlock()

	shouldListen := enabled && (peerCtx.Connected || explicitTCP != "")
	if !shouldListen {
		return e.stopListeners()
	}

	targetTCP := explicitTCP
	targetUDP := explicitUDP
	if targetTCP == "" {
		ip := strings.TrimSpace(peerCtx.LocalVirtualIP)
		if ip == "" {
			return e.stopListeners()
		}
		targetTCP = net.JoinHostPort(ip, strconv.Itoa(tcpPort))
		if targetUDP == "" {
			targetUDP = net.JoinHostPort(ip, strconv.Itoa(udpPort))
		}
	} else if targetUDP == "" {
		host, _, err := net.SplitHostPort(targetTCP)
		if err != nil {
			host = "127.0.0.1"
		}
		targetUDP = net.JoinHostPort(host, "0")
	}

	key := targetTCP + "|" + targetUDP
	e.listenMu.Lock()
	if e.tcpListener != nil && e.udpConn != nil && e.listenHostKey == key {
		e.listenMu.Unlock()
		return nil
	}
	oldTCP := e.tcpListener
	oldUDP := e.udpConn
	e.tcpListener = nil
	e.udpConn = nil
	e.boundTCPAddr = ""
	e.boundUDPAddr = ""
	e.listenHostKey = ""
	e.listenMu.Unlock()

	if oldTCP != nil {
		_ = oldTCP.Close()
	}
	if oldUDP != nil {
		_ = oldUDP.Close()
	}

	ln, err := net.Listen("tcp", targetTCP)
	if err != nil {
		return fmt.Errorf("listen remote-desktop control on %s: %w", targetTCP, err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", targetUDP)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("resolve remote-desktop media %s: %w", targetUDP, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("listen remote-desktop media on %s: %w", targetUDP, err)
	}
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)

	e.listenMu.Lock()
	e.mu.RLock()
	stillEnabled := e.enabled
	e.mu.RUnlock()
	if !stillEnabled {
		e.listenMu.Unlock()
		_ = ln.Close()
		_ = udpConn.Close()
		return nil
	}
	e.tcpListener = ln
	e.udpConn = udpConn
	e.boundTCPAddr = ln.Addr().String()
	e.boundUDPAddr = udpConn.LocalAddr().String()
	e.listenHostKey = key
	e.listenMu.Unlock()

	go e.acceptLoop(ln)
	go e.udpReadLoop(udpConn)
	return nil
}

func (e *Engine) stopListeners() error {
	e.listenMu.Lock()
	ln := e.tcpListener
	uc := e.udpConn
	e.tcpListener = nil
	e.udpConn = nil
	e.boundTCPAddr = ""
	e.boundUDPAddr = ""
	e.listenHostKey = ""
	e.listenMu.Unlock()
	var err1, err2 error
	if ln != nil {
		err1 = ln.Close()
	}
	if uc != nil {
		err2 = uc.Close()
	}
	return errors.Join(err1, err2)
}

func (e *Engine) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			e.listenMu.Lock()
			active := e.tcpListener == ln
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
			e.handleIncomingControl(c)
		}(conn)
	}
}

func (e *Engine) udpReadLoop(conn *net.UDPConn) {
	buf := make([]byte, MaxUDPPacketSize+128)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			e.listenMu.Lock()
			active := e.udpConn == conn
			e.listenMu.Unlock()
			if !active {
				return
			}
			continue
		}
		hdr, payload, pErr := ParseUDPPacket(buf[:n])
		if pErr != nil {
			continue
		}
		e.hostByTagMu.RLock()
		hs := e.hostByTag[hdr.SessionTag]
		e.hostByTagMu.RUnlock()
		if hs == nil {
			continue
		}
		hs.handleUDP(conn, addr, hdr, payload)
	}
}

func (e *Engine) registerSession(snapshot SessionSnapshot, client *ClientSession, host *hostSession, cancel context.CancelFunc) {
	now := time.Now().UTC()
	if snapshot.StartedAt.IsZero() {
		snapshot.StartedAt = now
	}
	snapshot.UpdatedAt = now
	e.sessionsMu.Lock()
	e.sessions[snapshot.SessionID] = &trackedSession{
		snapshot: snapshot.Clone(),
		client:   client,
		host:     host,
		cancel:   cancel,
	}
	e.order = append(e.order, snapshot.SessionID)
	e.sessionsMu.Unlock()
	e.emitSessionUpdated(snapshot)
	if snapshot.Direction == DirectionIncoming {
		e.emitIncomingChanged()
	}
}

func (e *Engine) attachSessionHandles(sessionID string, client *ClientSession, host *hostSession) {
	e.sessionsMu.Lock()
	if s, ok := e.sessions[sessionID]; ok {
		if client != nil {
			s.client = client
		}
		if host != nil {
			s.host = host
		}
	}
	e.sessionsMu.Unlock()
}

func (e *Engine) updateSession(sessionID string, mutate func(*SessionSnapshot)) (SessionSnapshot, bool) {
	e.sessionsMu.Lock()
	s, ok := e.sessions[sessionID]
	if !ok {
		e.sessionsMu.Unlock()
		return SessionSnapshot{}, false
	}
	prevState := s.snapshot.State
	dir := s.snapshot.Direction
	mutate(&s.snapshot)
	s.snapshot.UpdatedAt = time.Now().UTC()
	snap := s.snapshot.Clone()
	e.sessionsMu.Unlock()

	e.emitSessionUpdated(snap)
	if dir == DirectionIncoming && prevState != snap.State {
		e.emitIncomingChanged()
	}
	return snap, true
}

func (e *Engine) emitSessionUpdated(snapshot SessionSnapshot) {
	e.mu.RLock()
	cb := e.opts.OnSessionUpdated
	e.mu.RUnlock()
	if cb != nil {
		cb(snapshot.Clone())
	}
}

func (e *Engine) emitIncomingChanged() {
	e.mu.RLock()
	cb := e.opts.OnIncomingChanged
	e.mu.RUnlock()
	if cb != nil {
		cb(e.ActiveIncomingSessions())
	}
}

func (e *Engine) peerControlAddr(peer clientapi.Device) string {
	e.mu.RLock()
	resolver := e.opts.PeerControlAddrResolver
	dialPort := e.opts.DialControlPort
	e.mu.RUnlock()
	if resolver != nil {
		return resolver(peer)
	}
	return net.JoinHostPort(strings.TrimSpace(peer.VirtualIP), strconv.Itoa(dialPort))
}

func randomUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	v := binary.BigEndian.Uint64(b[:])
	if v == 0 {
		v = 1
	}
	return v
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

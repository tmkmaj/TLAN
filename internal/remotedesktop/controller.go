package remotedesktop

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/plugins"
)

// ClientSession represents one live outgoing remote desktop connection from
// this controller to a remote host. It is completely decoupled from any single
// Viewer Window so it can live in a multi-tab window, pop out into a standalone
// window, or dock back into a tab without dropping a frame or disconnecting.
type ClientSession struct {
	engine     *Engine
	sessionID  string
	sessionTag uint64
	peer       clientapi.Device
	tcpConn    net.Conn
	tcpWriteMu sync.Mutex
	udpConn    *net.UDPConn
	hostUDP    *net.UDPAddr

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	closed    atomic.Bool

	inputCh      chan InputEvent
	decodeCh     chan *AssembledFrame
	reassembler  *FrameReassembler
	telemetry    *TelemetryTracker
	decoder      VideoDecoder
	jpegFallback *JPEGDecoder
	clipboard    ClipboardIO
	clipMu       sync.Mutex
	lastClip     [32]byte

	mu          sync.RWMutex
	cfg         StreamConfig
	relayMode   bool
	stats       SessionStats
	latestFrame *DecodedFrame

	cbMu    sync.RWMutex
	onFrame func(*DecodedFrame)
	onStats func(SessionStats)
	onClose func(reason string)

	pingSeq           atomic.Uint32
	lastPLINano       atomic.Int64
	lastUDPRecvNano   atomic.Int64
	heartbeatInterval time.Duration
	readTimeout       time.Duration
	hiResTimer        bool
}

// SessionID returns the unique identifier for this remote desktop session.
func (c *ClientSession) SessionID() string { return c.sessionID }

// PeerID returns the remote host's device ID.
func (c *ClientSession) PeerID() string { return c.peer.ID }

// PeerName returns the remote host's display name.
func (c *ClientSession) PeerName() string {
	if name := strings.TrimSpace(c.peer.Name); name != "" {
		return name
	}
	return c.peer.ID
}

// PeerIP returns the remote host's virtual IP.
func (c *ClientSession) PeerIP() string { return c.peer.VirtualIP }

// Closed reports whether the session has been terminated.
func (c *ClientSession) Closed() bool { return c.closed.Load() }

// StreamConfig returns the current controller stream settings.
func (c *ClientSession) StreamConfig() StreamConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Stats returns a snapshot of the live HUD telemetry metrics.
func (c *ClientSession) Stats() SessionStats {
	c.mu.RLock()
	st := c.stats
	c.mu.RUnlock()

	now := time.Now()
	rtt, bps, fps, loss, encMs, decMs, nacks, kfs := c.telemetry.Snapshot(now)
	st.RTTMs = rtt
	st.BytesPerSec = bps
	st.BitrateBPS = bps * 8
	st.CurrentFPS = fps
	st.PacketLossPct = loss
	st.EncodeMs = encMs
	st.DecodeMs = decMs
	st.NACKCount = nacks
	st.KeyframeCount = kfs
	st.UpdatedAt = now
	return st
}

// LatestFrame returns the most recently decoded BGRA frame (may be nil before first frame).
func (c *ClientSession) LatestFrame() *DecodedFrame {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.latestFrame
}

// SetCallbacks binds (or re-binds when detaching/docking between viewer windows)
// UI event callbacks without disturbing the underlying network stream.
func (c *ClientSession) SetCallbacks(
	onFrame func(*DecodedFrame),
	onStats func(SessionStats),
	onClose func(reason string),
) {
	c.cbMu.Lock()
	c.onFrame = onFrame
	c.onStats = onStats
	c.onClose = onClose
	c.cbMu.Unlock()
}

// UpdateNetworkPath updates the displayed TLAN mesh path ("direct UDP" vs "relay TCP/TLS").
func (c *ClientSession) UpdateNetworkPath(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	relay := strings.Contains(strings.ToLower(path), "relay")
	c.mu.Lock()
	prevRelay := c.relayMode
	c.stats.NetworkPath = path
	c.relayMode = relay
	c.cfg.RelayMode = relay
	cfgCopy := c.cfg
	c.mu.Unlock()
	if prevRelay != relay && !c.closed.Load() {
		_ = c.UpdateStreamConfig(cfgCopy)
	}
}

// UpdateStreamConfig hot-switches resolution, FPS, or view-only mode without reconnecting.
func (c *ClientSession) UpdateStreamConfig(cfg StreamConfig) error {
	if c.closed.Load() {
		return ErrSessionClosed
	}
	norm := cfg.Normalized()
	c.mu.Lock()
	norm.RelayMode = c.relayMode || norm.RelayMode
	c.cfg = norm
	c.stats.Quality = norm.Quality
	c.stats.RequestedFPS = norm.FPS
	c.stats.ViewOnly = norm.ViewOnly
	c.mu.Unlock()

	c.engine.updateSession(c.sessionID, func(s *SessionSnapshot) {
		s.ViewOnly = norm.ViewOnly
		s.Stats.Quality = norm.Quality
		s.Stats.RequestedFPS = norm.FPS
		s.Stats.ViewOnly = norm.ViewOnly
	})

	return c.sendControlJSON(MsgStreamConfig, StreamConfigMessage{
		SessionID:   c.sessionID,
		Quality:     norm.Quality,
		FPS:         norm.FPS,
		ViewOnly:    norm.ViewOnly,
		RelayMode:   norm.RelayMode,
		BitrateKbps: norm.BitrateKbps,
	})
}

// SendInput queues a mouse or keyboard input event to the remote host.
// High-frequency mouse moves are coalesced if the queue backs up so latency stays minimal.
func (c *ClientSession) SendInput(ev InputEvent) {
	if c.closed.Load() {
		return
	}
	c.mu.RLock()
	viewOnly := c.cfg.ViewOnly
	c.mu.RUnlock()
	if viewOnly {
		return
	}
	select {
	case c.inputCh <- ev:
	default:
		if ev.Kind == InputMouseMove {
			// Drop stale move rather than blocking UI thread.
			return
		}
		// For clicks/keys, drain one stale item if possible and enqueue.
		select {
		case <-c.inputCh:
		default:
		}
		select {
		case c.inputCh <- ev:
		default:
		}
	}
}

// SendClipboard sends UTF-8 text to the remote host's clipboard.
func (c *ClientSession) SendClipboard(text string) error {
	if c.closed.Load() || text == "" || len(text) > MaxClipboardBytes {
		return nil
	}
	sum := sha256.Sum256([]byte(text))
	c.clipMu.Lock()
	c.lastClip = sum
	c.clipMu.Unlock()
	return c.sendControlJSON(MsgClipboard, ClipboardMessage{
		SessionID: c.sessionID,
		Text:      text,
	})
}

// RequestKeyframe asks the host to emit an immediate IDR keyframe (PLI).
func (c *ClientSession) RequestKeyframe(reason string) error {
	if c.closed.Load() {
		return ErrSessionClosed
	}
	return c.sendControlJSON(MsgRequestKeyframe, KeyframeRequestMessage{
		SessionID: c.sessionID,
		Reason:    reason,
	})
}

func (c *ClientSession) requestKeyframeThrottled(reason string, cooldown time.Duration) {
	now := time.Now().UnixNano()
	last := c.lastPLINano.Load()
	if now-last < int64(cooldown) {
		return
	}
	if c.lastPLINano.CompareAndSwap(last, now) {
		_ = c.RequestKeyframe(reason)
	}
}

// Disconnect cleanly closes the remote desktop session.
func (c *ClientSession) Disconnect(reasonCode string) {
	c.finish(reasonCode, true)
}

func (c *ClientSession) finish(reasonCode string, sendPeerDisconnect bool) {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if reasonCode == "" {
			reasonCode = ReasonUserClosed
		}
		if sendPeerDisconnect {
			_ = c.sendControlJSON(MsgDisconnect, DisconnectMessage{
				SessionID:  c.sessionID,
				ReasonCode: reasonCode,
			})
		}
		c.cancel()
		if c.hiResTimer {
			endHighResTimer()
		}
		if c.tcpConn != nil {
			_ = c.tcpConn.Close()
		}
		if c.udpConn != nil {
			_ = c.udpConn.Close()
		}
		if c.decoder != nil {
			_ = c.decoder.Close()
		}
		c.engine.updateSession(c.sessionID, func(s *SessionSnapshot) {
			if !s.State.IsTerminal() {
				s.State = StateDisconnected
				s.ReasonCode = reasonCode
			}
		})
		c.cbMu.RLock()
		onClose := c.onClose
		c.cbMu.RUnlock()
		if onClose != nil {
			onClose(reasonCode)
		}
	})
}

func (c *ClientSession) sendControlFrame(msgType byte, payload []byte) error {
	c.tcpWriteMu.Lock()
	defer c.tcpWriteMu.Unlock()
	_ = c.tcpConn.SetWriteDeadline(time.Now().Add(DefaultControlWriteTimeout))
	return writeControlFrame(c.tcpConn, msgType, payload)
}

func (c *ClientSession) sendControlJSON(msgType byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.sendControlFrame(msgType, raw)
}

// RequestControl initiates remote desktop requests to one or more online peers
// concurrently (batch request). Each peer is validated independently so one
// offline or missing-plugin peer never blocks valid targets.
func (e *Engine) RequestControl(ctx context.Context, targets []clientapi.Device, reqCfg StreamConfig) ([]BatchConnectResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(targets) == 0 {
		return nil, ErrNoTargets
	}

	e.mu.RLock()
	enabled := e.enabled
	peerCtx := e.peerCtx.Clone()
	e.mu.RUnlock()

	if !enabled {
		return nil, plugins.ErrLocalPluginNotInstalled
	}
	if !peerCtx.Connected && strings.TrimSpace(e.opts.ListenControlAddr) == "" && e.opts.PeerControlAddrResolver == nil {
		return nil, ErrNotConnected
	}

	normCfg := reqCfg.Normalized()

	// Deduplicate targets while preserving caller order.
	unique := make([]clientapi.Device, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		if t.ID == "" {
			continue
		}
		if _, dup := seen[t.ID]; dup {
			continue
		}
		seen[t.ID] = struct{}{}
		unique = append(unique, t)
	}
	if len(unique) == 0 {
		return nil, ErrNoTargets
	}

	results := make([]BatchConnectResult, len(unique))
	type job struct {
		index int
		peer  clientapi.Device
	}
	var toDial []job

	for i, peer := range unique {
		if !peer.Online {
			results[i] = BatchConnectResult{
				Peer:  peer,
				State: StateFailed,
				Error: ErrPeerOffline,
			}
			continue
		}
		if err := plugins.CheckMutualInstalled(core.PluginIDRemoteDesktop, peer, true); err != nil {
			results[i] = BatchConnectResult{
				Peer:       peer,
				State:      StateFailed,
				ReasonCode: ReasonPluginNotInstalled,
				Error:      err,
			}
			continue
		}
		toDial = append(toDial, job{index: i, peer: peer})
	}

	if len(toDial) == 0 {
		return results, nil
	}

	var wg sync.WaitGroup
	for _, j := range toDial {
		wg.Add(1)
		go func(item job) {
			defer wg.Done()
			results[item.index] = e.connectSinglePeer(ctx, peerCtx, item.peer, normCfg)
		}(j)
	}
	wg.Wait()
	return results, nil
}

func (e *Engine) connectSinglePeer(
	parentCtx context.Context,
	peerCtx PeerContext,
	peer clientapi.Device,
	reqCfg StreamConfig,
) BatchConnectResult {
	e.mu.RLock()
	ioTimeout := e.opts.IOTimeout
	consentTimeout := e.opts.ConsentTimeout
	dialTimeout := e.opts.DialTimeout
	heartbeatInterval := e.opts.ControlHeartbeatInterval
	readTimeout := e.opts.ControlReadTimeout
	mediaBindHost := strings.TrimSpace(e.opts.LocalMediaBindHost)
	e.mu.RUnlock()

	sessionID := "rd-" + randomHex(8)
	sessionTag := randomUint64()
	peerName := strings.TrimSpace(peer.Name)
	if peerName == "" {
		peerName = peer.ID
	}

	if mediaBindHost == "" {
		mediaBindHost = strings.TrimSpace(peerCtx.LocalVirtualIP)
	}
	if mediaBindHost == "" {
		mediaBindHost = "127.0.0.1"
	}

	peerPath := peerCtx.PeerPaths[peer.ID]
	if peerPath == "" {
		peerPath = "checking"
	}
	reqCfg.RelayMode = strings.Contains(strings.ToLower(peerPath), "relay")

	sessCtx, sessCancel := context.WithCancel(context.Background())

	e.registerSession(SessionSnapshot{
		SessionID: sessionID,
		Direction: DirectionOutgoing,
		PeerID:    peer.ID,
		PeerName:  peerName,
		PeerIP:    peer.VirtualIP,
		State:     StateConnecting,
		ViewOnly:  reqCfg.ViewOnly,
		Stats: SessionStats{
			Quality:      reqCfg.Quality,
			RequestedFPS: reqCfg.FPS,
			NetworkPath:  peerPath,
			ViewOnly:     reqCfg.ViewOnly,
		},
	}, nil, nil, sessCancel)

	// Open local UDP media socket strictly on our virtual IP (ephemeral port).
	localUDPAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(mediaBindHost, "0"))
	if err != nil {
		sessCancel()
		e.updateSession(sessionID, func(s *SessionSnapshot) {
			s.State = StateFailed
			s.Error = err.Error()
		})
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: err}
	}
	udpConn, err := net.ListenUDP("udp", localUDPAddr)
	if err != nil {
		sessCancel()
		e.updateSession(sessionID, func(s *SessionSnapshot) {
			s.State = StateFailed
			s.Error = err.Error()
		})
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: err}
	}
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)
	ctrlUDPPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	// Dial remote host control TCP port.
	targetAddr := e.peerControlAddr(peer)
	dialCtx, dialCancel := context.WithTimeout(parentCtx, dialTimeout)
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", targetAddr)
	dialCancel()
	if err != nil {
		_ = udpConn.Close()
		sessCancel()
		e.updateSession(sessionID, func(s *SessionSnapshot) {
			s.State = StateFailed
			s.Error = fmt.Errorf("connect to %s: %w", targetAddr, err).Error()
		})
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: err}
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	// Send TLRD/1 preamble + SESSION_OFFER.
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := writeControlPreamble(conn); err != nil {
		_ = conn.Close()
		_ = udpConn.Close()
		sessCancel()
		e.updateSession(sessionID, func(s *SessionSnapshot) { s.State = StateFailed; s.Error = err.Error() })
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: err}
	}

	offer := SessionOfferMessage{
		SessionID:         sessionID,
		SessionTag:        sessionTag,
		NetworkID:         peerCtx.NetworkID,
		SenderDeviceID:    peerCtx.LocalDeviceID,
		SenderName:        peerCtx.LocalName,
		ReceiverDeviceID:  peer.ID,
		PluginID:          core.PluginIDRemoteDesktop,
		ControllerUDPPort: ctrlUDPPort,
		Quality:           reqCfg.Quality,
		FPS:               reqCfg.FPS,
		ViewOnly:          reqCfg.ViewOnly,
		RelayMode:         reqCfg.RelayMode,
	}
	if err := writeControlJSON(conn, MsgSessionOffer, offer); err != nil {
		_ = conn.Close()
		_ = udpConn.Close()
		sessCancel()
		e.updateSession(sessionID, func(s *SessionSnapshot) { s.State = StateFailed; s.Error = err.Error() })
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: err}
	}

	e.updateSession(sessionID, func(s *SessionSnapshot) {
		s.State = StateWaitingConsent
	})

	// Wait for host DECISION (respecting parentCtx cancellation & consentTimeout).
	stopWait := context.AfterFunc(parentCtx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	_ = conn.SetReadDeadline(time.Now().Add(consentTimeout))
	msgType, payload, err := readControlFrame(conn, MaxControlFrameSize)
	stopWait()
	if err != nil {
		_ = conn.Close()
		_ = udpConn.Close()
		sessCancel()
		retErr := err
		state := StateFailed
		if parentCtx.Err() != nil {
			retErr = parentCtx.Err()
			state = StateDisconnected
		}
		e.updateSession(sessionID, func(s *SessionSnapshot) { s.State = state; s.Error = retErr.Error() })
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: state, Error: retErr}
	}
	if msgType != MsgSessionDecision {
		_ = conn.Close()
		_ = udpConn.Close()
		sessCancel()
		retErr := fmt.Errorf("expected SESSION_DECISION, got 0x%02x", msgType)
		e.updateSession(sessionID, func(s *SessionSnapshot) { s.State = StateFailed; s.Error = retErr.Error() })
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: retErr}
	}

	var decision SessionDecisionMessage
	if err := json.Unmarshal(payload, &decision); err != nil {
		_ = conn.Close()
		_ = udpConn.Close()
		sessCancel()
		e.updateSession(sessionID, func(s *SessionSnapshot) { s.State = StateFailed; s.Error = err.Error() })
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: err}
	}
	if !decision.Accepted {
		_ = conn.Close()
		_ = udpConn.Close()
		sessCancel()
		retErr := ErrRejected
		switch decision.ReasonCode {
		case ReasonPluginNotInstalled:
			retErr = plugins.ErrPeerPluginNotInstalled
		case ReasonTimeout:
			retErr = ErrConsentTimeout
		case ReasonUnauthorized:
			retErr = ErrUnauthorized
		default:
			if strings.TrimSpace(decision.Message) != "" {
				retErr = fmt.Errorf("%w: %s", ErrRejected, decision.Message)
			}
		}
		state := StateRejected
		if decision.ReasonCode == ReasonPluginNotInstalled || decision.ReasonCode == ReasonUnauthorized {
			state = StateFailed
		}
		e.updateSession(sessionID, func(s *SessionSnapshot) {
			s.State = state
			s.ReasonCode = decision.ReasonCode
			s.Error = retErr.Error()
		})
		return BatchConnectResult{
			Peer:       peer,
			SessionID:  sessionID,
			State:      state,
			ReasonCode: decision.ReasonCode,
			Error:      retErr,
		}
	}

	// Accepted! Compute host UDP destination.
	hostIPStr, _, splitErr := net.SplitHostPort(targetAddr)
	if splitErr != nil || hostIPStr == "" {
		hostIPStr = peer.VirtualIP
	}
	hostUDPPort := decision.HostUDPPort
	if hostUDPPort <= 0 {
		hostUDPPort = DefaultMediaPort
	}
	hostUDP, err := net.ResolveUDPAddr("udp", net.JoinHostPort(hostIPStr, strconv.Itoa(hostUDPPort)))
	if err != nil {
		_ = conn.Close()
		_ = udpConn.Close()
		sessCancel()
		e.updateSession(sessionID, func(s *SessionSnapshot) { s.State = StateFailed; s.Error = err.Error() })
		return BatchConnectResult{Peer: peer, SessionID: sessionID, State: StateFailed, Error: err}
	}

	dec, decErr := e.factory.NewDecoder()
	if decErr != nil {
		dec = NewJPEGDecoder()
	}

	beginHighResTimer()
	_, fpsClamped := ResolveTargetFPS(reqCfg.FPS, decision.HostMaxFPS)
	cs := &ClientSession{
		engine:       e,
		sessionID:    sessionID,
		sessionTag:   sessionTag,
		peer:         peer,
		tcpConn:      conn,
		udpConn:      udpConn,
		hostUDP:      hostUDP,
		ctx:          sessCtx,
		cancel:       sessCancel,
		inputCh:      make(chan InputEvent, 256),
		decodeCh:     make(chan *AssembledFrame, 6),
		reassembler:  NewFrameReassembler(),
		telemetry:    NewTelemetryTracker(),
		decoder:      dec,
		jpegFallback: NewJPEGDecoder(),
		clipboard:    e.factory.NewClipboard(),
		cfg:               reqCfg,
		relayMode:         reqCfg.RelayMode,
		heartbeatInterval: heartbeatInterval,
		readTimeout:       readTimeout,
		hiResTimer:        true,
		stats: SessionStats{
			TargetFPS:    decision.EffectiveFPS,
			RequestedFPS: reqCfg.FPS,
			FPSClamped:   fpsClamped,
			HostMaxFPS:   decision.HostMaxFPS,
			Width:        decision.EffectiveWidth,
			Height:       decision.EffectiveHeight,
			NativeWidth:  decision.NativeWidth,
			NativeHeight: decision.NativeHeight,
			Quality:      reqCfg.Quality,
			Codec:        decision.Codec,
			CaptureMode:  decision.CaptureMode,
			NetworkPath:  peerPath,
			ViewOnly:     decision.ViewOnly,
			UpdatedAt:    time.Now(),
		},
	}

	cs.lastUDPRecvNano.Store(time.Now().UnixNano())
	_ = conn.SetDeadline(time.Time{})
	e.attachSessionHandles(sessionID, cs, nil)
	e.updateSession(sessionID, func(s *SessionSnapshot) {
		s.State = StateConnected
		s.AutoAccepted = decision.AutoAccepted
		s.ViewOnly = decision.ViewOnly
		s.Stats = cs.Stats()
	})

	// Send initial UDP Hello + Ping to confirm bidirectional UDP path immediately.
	cs.sendUDPHello()
	cs.sendUDPPing()

	// Start session background loops.
	go cs.controlReadLoop()
	go cs.heartbeatLoop()
	go cs.inputWriteLoop()
	go cs.decodeLoop()
	go cs.udpReadLoop()
	go cs.telemetryLoop()
	go cs.clipboardWatchLoop()

	return BatchConnectResult{
		Peer:      peer,
		SessionID: sessionID,
		Session:   cs,
		State:     StateConnected,
	}
}

func (c *ClientSession) sendUDPHello() {
	if c.udpConn == nil || c.hostUDP == nil {
		return
	}
	pkt := MarshalUDPPacket(nil, UDPPacketHeader{
		Type:       UDPHello,
		SessionTag: c.sessionTag,
	}, nil)
	_, _ = c.udpConn.WriteToUDP(pkt, c.hostUDP)
}

func (c *ClientSession) sendUDPPing() {
	if c.udpConn == nil || c.hostUDP == nil {
		return
	}
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], uint64(time.Now().UnixNano()))
	pkt := MarshalUDPPacket(nil, UDPPacketHeader{
		Type:       UDPPing,
		SessionTag: c.sessionTag,
		SeqNum:     c.pingSeq.Add(1),
	}, payload[:])
	_, _ = c.udpConn.WriteToUDP(pkt, c.hostUDP)
}

func (c *ClientSession) inputWriteLoop() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case ev := <-c.inputCh:
			if err := c.sendControlFrame(MsgInputEvent, EncodeInputEvent(ev)); err != nil {
				c.finish("control_write_error", false)
				return
			}
		}
	}
}

func (c *ClientSession) heartbeatLoop() {
	interval := c.heartbeatInterval
	if interval <= 0 {
		interval = DefaultControlHeartbeatInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			if err := c.sendControlFrame(MsgHeartbeat, nil); err != nil {
				if c.ctx.Err() == nil {
					c.finish("control_write_error", false)
				}
				return
			}
		}
	}
}

func (c *ClientSession) controlReadLoop() {
	readTimeout := c.readTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultControlReadTimeout
	}
	for {
		if c.ctx.Err() != nil {
			return
		}
		_ = c.tcpConn.SetReadDeadline(time.Now().Add(readTimeout))
		msgType, payload, err := readControlFrame(c.tcpConn, MaxControlFrameSize)
		if err != nil {
			if c.ctx.Err() != nil {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				// Keep session alive when authenticated UDP packets are still
				// flowing (e.g. older host without TCP MsgHeartbeat).
				if last := c.lastUDPRecvNano.Load(); last > 0 && time.Since(time.Unix(0, last)) < readTimeout {
					continue
				}
			}
			c.finish("connection_lost", false)
			return
		}
		switch msgType {
		case MsgHeartbeat:
			continue
		case MsgStreamState:
			var msg StreamStateMessage
			if json.Unmarshal(payload, &msg) == nil {
				c.mu.Lock()
				resChanged := msg.EffectiveWidth != c.stats.Width || msg.EffectiveHeight != c.stats.Height
				c.stats.Width = msg.EffectiveWidth
				c.stats.Height = msg.EffectiveHeight
				c.stats.NativeWidth = msg.NativeWidth
				c.stats.NativeHeight = msg.NativeHeight
				c.stats.TargetFPS = msg.EffectiveFPS
				c.stats.RequestedFPS = msg.RequestedFPS
				c.stats.FPSClamped = msg.FPSClamped
				c.stats.HostMaxFPS = msg.HostMaxFPS
				c.stats.Quality = msg.Quality
				c.stats.Codec = msg.Codec
				c.stats.CaptureMode = msg.CaptureMode
				c.stats.ViewOnly = msg.ViewOnly
				c.stats.SecureDesktop = msg.SecureDesktop
				c.mu.Unlock()
				if resChanged {
					c.reassembler.Reset()
				}
				st := c.Stats()
				c.engine.updateSession(c.sessionID, func(s *SessionSnapshot) {
					s.ViewOnly = msg.ViewOnly
					s.Stats = st
				})
				c.cbMu.RLock()
				cb := c.onStats
				c.cbMu.RUnlock()
				if cb != nil {
					cb(st)
				}
			}
		case MsgClipboard:
			if !c.engine.Config().ClipboardSync || c.clipboard == nil {
				continue
			}
			var msg ClipboardMessage
			if json.Unmarshal(payload, &msg) == nil && len(msg.Text) <= MaxClipboardBytes {
				sum := sha256.Sum256([]byte(msg.Text))
				c.clipMu.Lock()
				same := sum == c.lastClip
				c.lastClip = sum
				c.clipMu.Unlock()
				if !same {
					_ = c.clipboard.WriteText(msg.Text)
				}
			}
		case MsgDisconnect:
			var msg DisconnectMessage
			_ = json.Unmarshal(payload, &msg)
			reason := msg.ReasonCode
			if reason == "" {
				reason = ReasonHostDisconnected
			}
			c.finish(reason, false)
			return
		}
	}
}

func (c *ClientSession) udpReadLoop() {
	buf := make([]byte, MaxUDPPacketSize+128)

	for {
		if c.ctx.Err() != nil {
			return
		}
		_ = c.udpConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, _, err := c.udpConn.ReadFromUDP(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) || c.ctx.Err() != nil {
				return
			}
			continue
		}
		now := time.Now()
		hdr, payload, pErr := ParseUDPPacket(buf[:n])
		if pErr != nil || hdr.SessionTag != c.sessionTag {
			continue
		}
		c.lastUDPRecvNano.Store(now.UnixNano())

		switch hdr.Type {
		case UDPPong:
			if len(payload) >= 8 {
				sentNano := int64(binary.BigEndian.Uint64(payload[:8]))
				if rtt := time.Duration(now.UnixNano() - sentNano); rtt >= 0 && rtt < 10*time.Second {
					c.telemetry.RecordRTT(rtt)
				}
			}
		case UDPVideoFrag:
			c.telemetry.RecordUDPPacket(hdr.SeqNum, n, now)
			assembled, droppedOlder := c.reassembler.Push(hdr, payload, now)
			if droppedOlder && assembled != nil && !assembled.KeyFrame && assembled.CodecWire == CodecWireH264 {
				// Missing an earlier P-frame invalidates H.264 reference chain; request quick IDR.
				c.requestKeyframeThrottled("dropped_reference", 200*time.Millisecond)
			}
			if assembled == nil {
				continue
			}
			c.enqueueForDecode(assembled)
		}
	}
}

func (c *ClientSession) enqueueForDecode(assembled *AssembledFrame) {
	if assembled.KeyFrame {
		// Fresh IDR keyframe supersedes any older queued frames: fast-forward immediately.
		for {
			select {
			case <-c.decodeCh:
			default:
				goto sendKF
			}
		}
	sendKF:
		select {
		case c.decodeCh <- assembled:
		case <-c.ctx.Done():
		default:
		}
		return
	}

	select {
	case c.decodeCh <- assembled:
		return
	default:
	}

	// Queue is full: for intra-only JPEG drop oldest; for H.264 wait briefly so we
	// don't break the P-frame reference chain unless the decoder is genuinely overloaded.
	if assembled.CodecWire == CodecWireJPEG {
		select {
		case <-c.decodeCh:
		default:
		}
		select {
		case c.decodeCh <- assembled:
		default:
		}
		return
	}

	timer := time.NewTimer(4 * time.Millisecond)
	select {
	case c.decodeCh <- assembled:
		timer.Stop()
	case <-c.ctx.Done():
		timer.Stop()
	case <-timer.C:
		// Decoder genuinely fell behind; drop this P-frame and request clean IDR catch-up.
		c.requestKeyframeThrottled("decode_backpressure", 400*time.Millisecond)
	}
}

func (c *ClientSession) decodeLoop() {
	for {
		var assembled *AssembledFrame
		select {
		case <-c.ctx.Done():
			return
		case assembled = <-c.decodeCh:
		}
		if assembled == nil {
			continue
		}

		// If a fresher KeyFrame (or newer JPEG) is already queued behind this frame,
		// skip straight to it so high-res rendering never accumulates latency.
	fastForward:
		for len(c.decodeCh) > 0 {
			if assembled.CodecWire == CodecWireJPEG {
				select {
				case next := <-c.decodeCh:
					if next != nil {
						assembled = next
					}
				default:
					break fastForward
				}
				continue
			}
			break
		}

		var decoded *DecodedFrame
		var decErr error
		if assembled.CodecWire == CodecWireJPEG {
			decoded, decErr = c.jpegFallback.Decode(assembled.CodecWire, assembled.Width, assembled.Height, assembled.Data)
		} else {
			decoded, decErr = c.decoder.Decode(assembled.CodecWire, assembled.Width, assembled.Height, assembled.Data)
		}
		if decErr != nil {
			c.requestKeyframeThrottled("decode_error", 250*time.Millisecond)
			continue
		}
		if decoded == nil || len(decoded.BGRA) == 0 {
			continue
		}
		now := time.Now()
		decoded.FrameID = assembled.FrameID
		decoded.EncodeMs = float64(assembled.EncodeUs) / 1000.0
		c.telemetry.RecordRenderedFrame(assembled.EncodeUs, decoded.DecodeMs, assembled.KeyFrame, now)

		c.mu.Lock()
		c.latestFrame = decoded
		if decoded.Width > 0 && decoded.Height > 0 {
			c.stats.Width = decoded.Width
			c.stats.Height = decoded.Height
		}
		c.mu.Unlock()

		c.cbMu.RLock()
		onFrame := c.onFrame
		c.cbMu.RUnlock()
		if onFrame != nil {
			onFrame(decoded)
		}
	}
}

func (c *ClientSession) telemetryLoop() {
	nackTicker := time.NewTicker(15 * time.Millisecond)
	feedbackTicker := time.NewTicker(250 * time.Millisecond)
	pingTicker := time.NewTicker(400 * time.Millisecond)
	statsTicker := time.NewTicker(500 * time.Millisecond)
	defer nackTicker.Stop()
	defer feedbackTicker.Stop()
	defer pingTicker.Stop()
	defer statsTicker.Stop()

	helloCount := 0
	var lastNackTotal uint64

	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-nackTicker.C:
			nacks, expired := c.reassembler.CollectNacksAndExpire(now, 25*time.Millisecond)
			if len(nacks) > 0 && c.udpConn != nil && c.hostUDP != nil {
				c.telemetry.RecordNACK(len(nacks))
				pkt := MarshalUDPPacket(nil, UDPPacketHeader{
					Type:       UDPNack,
					SessionTag: c.sessionTag,
				}, EncodeNackPayload(nacks))
				_, _ = c.udpConn.WriteToUDP(pkt, c.hostUDP)
			}
			if expired {
				c.requestKeyframeThrottled("fragment_timeout", 250*time.Millisecond)
			}
		case now := <-feedbackTicker.C:
			if c.udpConn != nil && c.hostUDP != nil {
				rttMs, bytesPerSec, _, lossPct, _, _, nackTotal, _ := c.telemetry.Snapshot(now)
				var nackDelta uint32
				if nackTotal >= lastNackTotal {
					nackDelta = uint32(min(nackTotal-lastNackTotal, uint64(0xFFFFFFFF)))
				}
				lastNackTotal = nackTotal
				rttUs := uint32(max(0.0, rttMs*1000.0))
				lossPermille := uint32(max(0.0, lossPct*10.0+0.5))
				recvBPS := uint32(min(max(bytesPerSec*8, 0), int64(0xFFFFFFFF)))
				pkt := MarshalUDPPacket(nil, UDPPacketHeader{
					Type:       UDPFeedback,
					SessionTag: c.sessionTag,
				}, EncodeFeedbackPayload(FeedbackMetrics{
					RTTUs:        rttUs,
					LossPermille: lossPermille,
					RecvBPS:      recvBPS,
					NACKDelta:    nackDelta,
				}))
				_, _ = c.udpConn.WriteToUDP(pkt, c.hostUDP)
			}
		case <-pingTicker.C:
			c.sendUDPPing()
			if helloCount < 3 {
				c.sendUDPHello()
				helloCount++
			}
		case <-statsTicker.C:
			st := c.Stats()
			c.engine.updateSession(c.sessionID, func(s *SessionSnapshot) {
				if !s.State.IsTerminal() {
					s.Stats = st
				}
			})
			c.cbMu.RLock()
			onStats := c.onStats
			c.cbMu.RUnlock()
			if onStats != nil {
				onStats(st)
			}
		}
	}
}

func (c *ClientSession) clipboardWatchLoop() {
	if c.clipboard == nil {
		return
	}
	lastSeq := c.clipboard.Sequence()
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			if !c.engine.Config().ClipboardSync {
				continue
			}
			seq := c.clipboard.Sequence()
			if seq == 0 || seq == lastSeq {
				continue
			}
			lastSeq = seq
			text, err := c.clipboard.ReadText()
			if err != nil || text == "" || len(text) > MaxClipboardBytes {
				continue
			}
			sum := sha256.Sum256([]byte(text))
			c.clipMu.Lock()
			same := sum == c.lastClip
			c.lastClip = sum
			c.clipMu.Unlock()
			if same {
				continue
			}
			_ = c.SendClipboard(text)
		}
	}
}

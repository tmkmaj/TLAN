package remotedesktop

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

const hostRetransmitRingSize = 24

type cachedFramePackets struct {
	frameID uint32
	pkts    [][]byte
}

type pacedFrame struct {
	pkts          [][]byte
	target        *net.UDPAddr
	frameInterval time.Duration
	keyFrame      bool
	relayMode     bool
}

// hostSession serves one approved incoming controller connected to this PC.
type hostSession struct {
	engine     *Engine
	sessionID  string
	sessionTag uint64
	remoteIP   netip.Addr
	tcpConn    net.Conn
	tcpWriteMu sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc

	udpMu           sync.RWMutex
	udpTarget       *net.UDPAddr
	udpSeq          atomic.Uint32
	frameIDSeq      atomic.Uint32
	sendCh          chan pacedFrame
	lastUDPRecvNano atomic.Int64

	heartbeatInterval time.Duration
	readTimeout       time.Duration

	ringMu sync.RWMutex
	ring   [hostRetransmitRingSize]cachedFramePackets

	fbMu         sync.Mutex
	lastFB       FeedbackMetrics
	lastFBAt     time.Time
	fbSeq        uint64
	nackBurstCnt atomic.Uint32

	cfgMu          sync.Mutex
	desiredCfg     StreamConfig
	cfgDirty       bool
	forceKF        atomic.Bool
	viewOnly       atomic.Bool
	disconnectOnce sync.Once

	input     InputInjector
	clipboard ClipboardIO
	clipMu    sync.Mutex
	lastClip  [32]byte
}

func (e *Engine) handleIncomingControl(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	e.mu.RLock()
	ioTimeout := e.opts.IOTimeout
	consentTimeout := e.opts.ConsentTimeout
	heartbeatInterval := e.opts.ControlHeartbeatInterval
	readTimeout := e.opts.ControlReadTimeout
	onRequest := e.opts.OnIncomingRequest
	e.mu.RUnlock()

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := readControlPreamble(conn); err != nil {
		return
	}
	msgType, payload, err := readControlFrame(conn, MaxControlFrameSize)
	if err != nil || msgType != MsgSessionOffer {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	var offer SessionOfferMessage
	if err := json.Unmarshal(payload, &offer); err != nil {
		_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
			Accepted:   false,
			ReasonCode: ReasonInvalidOffer,
			Message:    "invalid session offer",
		})
		return
	}

	if !e.IsEnabled() {
		_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
			SessionID:  offer.SessionID,
			Accepted:   false,
			ReasonCode: ReasonPluginNotInstalled,
			Message:    "The peer does not have this plugin installed",
		})
		return
	}

	if offer.PluginID != core.PluginIDRemoteDesktop || strings.TrimSpace(offer.SessionID) == "" || offer.SessionTag == 0 {
		_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
			SessionID:  offer.SessionID,
			Accepted:   false,
			ReasonCode: ReasonInvalidOffer,
			Message:    "malformed remote desktop offer",
		})
		return
	}

	// Strict IP-to-DeviceID authentication so a malicious peer cannot spoof a
	// whitelisted member's DeviceID.
	remoteIP, err := extractRemoteIP(conn.RemoteAddr())
	if err != nil {
		_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
			SessionID:  offer.SessionID,
			Accepted:   false,
			ReasonCode: ReasonUnauthorized,
			Message:    "unable to resolve remote IP",
		})
		return
	}

	e.mu.RLock()
	peerCtx := e.peerCtx.Clone()
	cfg := e.config.Clone()
	e.mu.RUnlock()

	senderPeer, authErr := verifyIncomingSender(peerCtx, remoteIP, offer)
	if authErr != nil {
		_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
			SessionID:  offer.SessionID,
			Accepted:   false,
			ReasonCode: ReasonUnauthorized,
			Message:    authErr.Error(),
		})
		return
	}

	senderName := strings.TrimSpace(senderPeer.Name)
	if senderName == "" {
		senderName = strings.TrimSpace(offer.SenderName)
	}
	if senderName == "" {
		senderName = offer.SenderDeviceID
	}

	sessionCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopCancelWatch := context.AfterFunc(sessionCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancelWatch()

	reqQuality := NormalizeQualityPreset(string(offer.Quality))
	reqFPS := NormalizeFPSPreset(offer.FPS)

	e.registerSession(SessionSnapshot{
		SessionID: offer.SessionID,
		Direction: DirectionIncoming,
		PeerID:    offer.SenderDeviceID,
		PeerName:  senderName,
		PeerIP:    remoteIP.String(),
		State:     StateWaitingConsent,
		ViewOnly:  offer.ViewOnly,
	}, nil, nil, cancel)

	// Consent or independent remote-desktop Auto-Accept Allowlist check.
	autoAccepted := false
	decision := DecisionReject
	if cfg.ShouldAutoAccept(offer.SenderDeviceID) {
		autoAccepted = true
		decision = DecisionAccept
	} else if onRequest != nil {
		consentCtx, consentCancel := context.WithTimeout(sessionCtx, consentTimeout)
		var reqErr error
		decision, reqErr = onRequest(consentCtx, IncomingRequest{
			SessionID:        offer.SessionID,
			NetworkID:        offer.NetworkID,
			SenderDeviceID:   offer.SenderDeviceID,
			SenderName:       senderName,
			SenderIP:         remoteIP.String(),
			ReceiverDeviceID: offer.ReceiverDeviceID,
			Quality:          reqQuality,
			FPS:              reqFPS,
			ViewOnly:         offer.ViewOnly,
		})
		consentCancel()
		if reqErr != nil {
			reason := ReasonRejected
			if errors.Is(reqErr, context.DeadlineExceeded) {
				reason = ReasonTimeout
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
				SessionID:  offer.SessionID,
				Accepted:   false,
				ReasonCode: reason,
				Message:    reqErr.Error(),
			})
			e.updateSession(offer.SessionID, func(s *SessionSnapshot) {
				s.State = StateRejected
				s.ReasonCode = reason
				s.Error = reqErr.Error()
			})
			return
		}
	}

	if decision == DecisionReject {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
			SessionID:  offer.SessionID,
			Accepted:   false,
			ReasonCode: ReasonRejected,
			Message:    "remote control rejected by host",
		})
		e.updateSession(offer.SessionID, func(s *SessionSnapshot) {
			s.State = StateRejected
			s.ReasonCode = ReasonRejected
		})
		return
	}

	if decision == DecisionAcceptAndTrust {
		updatedCfg := e.Config().WithAddedAutoAcceptDevice(offer.SenderDeviceID)
		updatedCfg.AutoAcceptEnabled = true
		_ = e.UpdateConfig(updatedCfg)
		cfg = updatedCfg
	}

	// Probe display capabilities and negotiate effective stream settings.
	disp := e.factory.DisplayInfo()
	if disp.Width <= 0 || disp.Height <= 0 {
		disp.Width, disp.Height = 1920, 1080
	}
	if disp.MaxFPS <= 0 {
		disp.MaxFPS = 60
	}
	effW, effH := ComputeTargetDimensions(disp.Width, disp.Height, reqQuality)
	effFPS, fpsClamped := ResolveTargetFPS(reqFPS, disp.MaxFPS)
	targetBPS := ComputeTargetBitrateBPS(effW, effH, effFPS, reqQuality, offer.RelayMode)

	capturer, err := e.factory.NewCapturer()
	if err != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
			SessionID:  offer.SessionID,
			Accepted:   false,
			ReasonCode: "capture_init_failed",
			Message:    err.Error(),
		})
		e.updateSession(offer.SessionID, func(s *SessionSnapshot) {
			s.State = StateFailed
			s.Error = err.Error()
		})
		return
	}
	defer capturer.Close()

	if cw, ch := capturer.NativeSize(); cw > 0 && ch > 0 {
		disp.Width, disp.Height = cw, ch
		effW, effH = ComputeTargetDimensions(disp.Width, disp.Height, reqQuality)
		targetBPS = ComputeTargetBitrateBPS(effW, effH, effFPS, reqQuality, offer.RelayMode)
	}

	encoder, err := e.factory.NewEncoder(effW, effH, effFPS, targetBPS)
	if err != nil {
		encoder = NewJPEGEncoder(effW, effH, effFPS, targetBPS)
	}
	defer func() {
		if encoder != nil {
			_ = encoder.Close()
		}
	}()

	hs := &hostSession{
		engine:            e,
		sessionID:         offer.SessionID,
		sessionTag:        offer.SessionTag,
		remoteIP:          remoteIP,
		tcpConn:           conn,
		ctx:               sessionCtx,
		cancel:            cancel,
		sendCh:            make(chan pacedFrame, 2),
		heartbeatInterval: heartbeatInterval,
		readTimeout:       readTimeout,
		desiredCfg: StreamConfig{
			Quality:   reqQuality,
			FPS:       reqFPS,
			ViewOnly:  offer.ViewOnly,
			RelayMode: offer.RelayMode,
		},
		input:     e.factory.NewInputInjector(),
		clipboard: e.factory.NewClipboard(),
	}
	hs.viewOnly.Store(offer.ViewOnly)
	hs.forceKF.Store(true)
	hs.lastUDPRecvNano.Store(time.Now().UnixNano())
	if offer.ControllerUDPPort > 0 && offer.ControllerUDPPort <= 65535 {
		hs.udpTarget = &net.UDPAddr{
			IP:   net.ParseIP(remoteIP.String()),
			Port: offer.ControllerUDPPort,
		}
	}

	e.hostByTagMu.Lock()
	e.hostByTag[offer.SessionTag] = hs
	e.hostByTagMu.Unlock()
	defer func() {
		e.hostByTagMu.Lock()
		if e.hostByTag[offer.SessionTag] == hs {
			delete(e.hostByTag, offer.SessionTag)
		}
		e.hostByTagMu.Unlock()
		if hs.input != nil {
			hs.input.ReleaseAll()
		}
	}()

	e.attachSessionHandles(offer.SessionID, nil, hs)

	// Send ACCEPT decision with host display capabilities and UDP port.
	_ = conn.SetDeadline(time.Time{}) // switch to active long-lived control stream
	if err := hs.sendControlJSON(MsgSessionDecision, SessionDecisionMessage{
		SessionID:       offer.SessionID,
		Accepted:        true,
		AutoAccepted:    autoAccepted,
		HostUDPPort:     e.ListenMediaPort(),
		NativeWidth:     disp.Width,
		NativeHeight:    disp.Height,
		HostMaxFPS:      disp.MaxFPS,
		EffectiveWidth:  effW,
		EffectiveHeight: effH,
		EffectiveFPS:    effFPS,
		Codec:           encoder.Name(),
		CaptureMode:     capturer.Mode(),
		ViewOnly:        offer.ViewOnly,
	}); err != nil {
		e.updateSession(offer.SessionID, func(s *SessionSnapshot) {
			s.State = StateFailed
			s.Error = err.Error()
		})
		return
	}

	e.updateSession(offer.SessionID, func(s *SessionSnapshot) {
		s.State = StateConnected
		s.AutoAccepted = autoAccepted
		s.ViewOnly = offer.ViewOnly
		s.Stats.NativeWidth = disp.Width
		s.Stats.NativeHeight = disp.Height
		s.Stats.HostMaxFPS = disp.MaxFPS
		s.Stats.Width = effW
		s.Stats.Height = effH
		s.Stats.TargetFPS = effFPS
		s.Stats.RequestedFPS = reqFPS
		s.Stats.FPSClamped = fpsClamped
		s.Stats.Quality = reqQuality
		s.Stats.Codec = encoder.Name()
		s.Stats.CaptureMode = capturer.Mode()
		s.Stats.ViewOnly = offer.ViewOnly
	})

	// Send initial StreamState confirmation.
	_ = hs.sendControlJSON(MsgStreamState, StreamStateMessage{
		SessionID:       offer.SessionID,
		Quality:         reqQuality,
		NativeWidth:     disp.Width,
		NativeHeight:    disp.Height,
		HostMaxFPS:      disp.MaxFPS,
		EffectiveWidth:  effW,
		EffectiveHeight: effH,
		EffectiveFPS:    effFPS,
		RequestedFPS:    reqFPS,
		FPSClamped:      fpsClamped,
		BitrateKbps:     targetBPS / 1000,
		Codec:           encoder.Name(),
		CaptureMode:     capturer.Mode(),
		ViewOnly:        offer.ViewOnly,
	})

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		hs.controlReadLoop()
	}()
	go func() {
		defer wg.Done()
		hs.heartbeatLoop()
	}()
	go func() {
		defer wg.Done()
		hs.clipboardWatchLoop()
	}()
	go func() {
		defer wg.Done()
		hs.sendLoop()
	}()

	// Run capture & encode loop on this goroutine until session ends.
	hs.streamLoop(capturer, &encoder, disp, effW, effH, effFPS, targetBPS, reqQuality, reqFPS, fpsClamped, offer.RelayMode)

	cancel()
	_ = conn.Close()
	wg.Wait()

	e.updateSession(offer.SessionID, func(s *SessionSnapshot) {
		if !s.State.IsTerminal() {
			s.State = StateDisconnected
		}
	})
}

func (hs *hostSession) sendControlFrame(msgType byte, payload []byte) error {
	hs.tcpWriteMu.Lock()
	defer hs.tcpWriteMu.Unlock()
	_ = hs.tcpConn.SetWriteDeadline(time.Now().Add(DefaultControlWriteTimeout))
	return writeControlFrame(hs.tcpConn, msgType, payload)
}

func (hs *hostSession) heartbeatLoop() {
	interval := hs.heartbeatInterval
	if interval <= 0 {
		interval = DefaultControlHeartbeatInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-hs.ctx.Done():
			return
		case <-ticker.C:
			if err := hs.sendControlFrame(MsgHeartbeat, nil); err != nil {
				if hs.ctx.Err() == nil {
					hs.cancel()
				}
				return
			}
		}
	}
}

func (hs *hostSession) sendControlJSON(msgType byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return hs.sendControlFrame(msgType, raw)
}

func (hs *hostSession) disconnect(reasonCode string) {
	hs.disconnectOnce.Do(func() {
		_ = hs.sendControlJSON(MsgDisconnect, DisconnectMessage{
			SessionID:  hs.sessionID,
			ReasonCode: reasonCode,
		})
		hs.engine.updateSession(hs.sessionID, func(s *SessionSnapshot) {
			s.State = StateDisconnected
			s.ReasonCode = reasonCode
		})
		hs.cancel()
		_ = hs.tcpConn.Close()
	})
}

func (hs *hostSession) controlReadLoop() {
	readTimeout := hs.readTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultControlReadTimeout
	}
	for {
		if hs.ctx.Err() != nil {
			return
		}
		_ = hs.tcpConn.SetReadDeadline(time.Now().Add(readTimeout))
		msgType, payload, err := readControlFrame(hs.tcpConn, MaxControlFrameSize)
		if err != nil {
			if hs.ctx.Err() != nil {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				// Keep session alive when authenticated UDP packets are still
				// flowing (e.g. older peer without TCP MsgHeartbeat).
				if last := hs.lastUDPRecvNano.Load(); last > 0 && time.Since(time.Unix(0, last)) < readTimeout {
					continue
				}
			}
			hs.cancel()
			return
		}
		switch msgType {
		case MsgHeartbeat:
			continue
		case MsgInputEvent:
			if hs.viewOnly.Load() || hs.input == nil {
				continue
			}
			ev, decErr := DecodeInputEvent(payload)
			if decErr == nil {
				if ev.Kind == InputReleaseAll {
					hs.input.ReleaseAll()
				} else {
					_ = hs.input.Inject(ev)
				}
			}
		case MsgStreamConfig:
			var msg StreamConfigMessage
			if json.Unmarshal(payload, &msg) == nil {
				hs.cfgMu.Lock()
				hs.desiredCfg = StreamConfig{
					Quality:     NormalizeQualityPreset(string(msg.Quality)),
					FPS:         NormalizeFPSPreset(msg.FPS),
					ViewOnly:    msg.ViewOnly,
					RelayMode:   msg.RelayMode,
					BitrateKbps: msg.BitrateKbps,
				}
				hs.cfgDirty = true
				hs.cfgMu.Unlock()
				if msg.ViewOnly && !hs.viewOnly.Swap(true) && hs.input != nil {
					hs.input.ReleaseAll()
				} else if !msg.ViewOnly {
					hs.viewOnly.Store(false)
				}
				hs.forceKF.Store(true)
			}
		case MsgRequestKeyframe:
			hs.forceKF.Store(true)
		case MsgClipboard:
			if !hs.engine.Config().ClipboardSync || hs.clipboard == nil {
				continue
			}
			var msg ClipboardMessage
			if json.Unmarshal(payload, &msg) == nil && len(msg.Text) <= MaxClipboardBytes {
				sum := sha256.Sum256([]byte(msg.Text))
				hs.clipMu.Lock()
				same := sum == hs.lastClip
				hs.lastClip = sum
				hs.clipMu.Unlock()
				if !same {
					_ = hs.clipboard.WriteText(msg.Text)
				}
			}
		case MsgDisconnect:
			var msg DisconnectMessage
			_ = json.Unmarshal(payload, &msg)
			hs.engine.updateSession(hs.sessionID, func(s *SessionSnapshot) {
				s.State = StateDisconnected
				s.ReasonCode = msg.ReasonCode
			})
			hs.cancel()
			return
		}
	}
}

func (hs *hostSession) clipboardWatchLoop() {
	if hs.clipboard == nil {
		return
	}
	lastSeq := hs.clipboard.Sequence()
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-hs.ctx.Done():
			return
		case <-ticker.C:
			if !hs.engine.Config().ClipboardSync {
				continue
			}
			seq := hs.clipboard.Sequence()
			if seq == 0 || seq == lastSeq {
				continue
			}
			lastSeq = seq
			text, err := hs.clipboard.ReadText()
			if err != nil || text == "" || len(text) > MaxClipboardBytes {
				continue
			}
			sum := sha256.Sum256([]byte(text))
			hs.clipMu.Lock()
			same := sum == hs.lastClip
			hs.lastClip = sum
			hs.clipMu.Unlock()
			if same {
				continue
			}
			_ = hs.sendControlJSON(MsgClipboard, ClipboardMessage{
				SessionID: hs.sessionID,
				Text:      text,
			})
		}
	}
}

func (hs *hostSession) handleUDP(conn *net.UDPConn, from *net.UDPAddr, hdr UDPPacketHeader, payload []byte) {
	if from == nil {
		return
	}
	// Verify UDP packet originates from the authenticated peer's IP.
	if addr, ok := netip.AddrFromSlice(from.IP); !ok || addr.Unmap() != hs.remoteIP.Unmap() {
		return
	}
	hs.lastUDPRecvNano.Store(time.Now().UnixNano())
	hs.udpMu.Lock()
	hs.udpTarget = &net.UDPAddr{IP: append(net.IP(nil), from.IP...), Port: from.Port, Zone: from.Zone}
	hs.udpMu.Unlock()

	switch hdr.Type {
	case UDPHello:
		// Target UDP address already recorded above; trigger fresh keyframe so
		// controller renders immediately after UDP path is confirmed.
		hs.forceKF.Store(true)
	case UDPPing:
		pong := MarshalUDPPacket(nil, UDPPacketHeader{
			Type:       UDPPong,
			SessionTag: hs.sessionTag,
			SeqNum:     hdr.SeqNum,
		}, payload)
		_, _ = conn.WriteToUDP(pong, from)
	case UDPNack:
		entries := DecodeNackPayload(payload)
		if len(entries) == 0 {
			return
		}
		hs.nackBurstCnt.Add(uint32(len(entries)))
		hs.ringMu.RLock()
		for _, req := range entries {
			slot := &hs.ring[req.FrameID%hostRetransmitRingSize]
			if slot.frameID != req.FrameID || int(req.FragIdx) >= len(slot.pkts) {
				continue
			}
			pkt := slot.pkts[req.FragIdx]
			if len(pkt) > 0 {
				_, _ = conn.WriteToUDP(pkt, from)
			}
		}
		hs.ringMu.RUnlock()
	case UDPFeedback:
		if fb, ok := DecodeFeedbackPayload(payload); ok {
			hs.fbMu.Lock()
			hs.lastFB = fb
			hs.lastFBAt = time.Now()
			hs.fbSeq++
			hs.fbMu.Unlock()
		}
	}
}

// sendLoop paces fragmented UDP video packets in smooth micro-bursts so large
// 1080p/Native frames never overflow router, socket, or relay queues in a single
// sub-millisecond spike.
func (hs *hostSession) sendLoop() {
	for {
		var pf pacedFrame
		select {
		case <-hs.ctx.Done():
			return
		case pf = <-hs.sendCh:
		}
		if len(pf.pkts) == 0 || pf.target == nil {
			continue
		}
		hs.engine.listenMu.Lock()
		udpConn := hs.engine.udpConn
		hs.engine.listenMu.Unlock()
		if udpConn == nil {
			continue
		}

		// Tiny P-frames (<= 6 packets) need zero pacing delay.
		if len(pf.pkts) <= 6 {
			for _, pkt := range pf.pkts {
				_, _ = udpConn.WriteToUDP(pkt, pf.target)
			}
			continue
		}

		burstSize := 4
		maxWindow := 8 * time.Millisecond
		if pf.keyFrame && len(pf.pkts) > 40 {
			maxWindow = 14 * time.Millisecond
		}
		if pf.relayMode {
			burstSize = 3
			maxWindow = 10 * time.Millisecond
			if pf.keyFrame && len(pf.pkts) > 40 {
				maxWindow = 18 * time.Millisecond
			}
		}
		window := pf.frameInterval * 55 / 100
		if window <= 0 || window > maxWindow {
			window = maxWindow
		}
		if window < 2*time.Millisecond {
			window = 2 * time.Millisecond
		}

		burstCount := (len(pf.pkts) + burstSize - 1) / burstSize
		gap := window / time.Duration(max(burstCount-1, 1))
		start := time.Now()

		for i, burstIdx := 0, 0; i < len(pf.pkts); i, burstIdx = i+burstSize, burstIdx+1 {
			end := min(i+burstSize, len(pf.pkts))
			for j := i; j < end; j++ {
				_, _ = udpConn.WriteToUDP(pf.pkts[j], pf.target)
			}
			if end >= len(pf.pkts) {
				break
			}
			nextAt := start.Add(time.Duration(burstIdx+1) * gap)
			if wait := time.Until(nextAt); wait >= 500*time.Microsecond {
				timer := time.NewTimer(wait)
				select {
				case <-hs.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}
	}
}

func (hs *hostSession) streamLoop(
	capturer ScreenCapturer,
	encoderPtr *VideoEncoder,
	disp DisplayInfo,
	effW, effH, effFPS, targetBPS int,
	curQuality QualityPreset,
	curReqFPS int,
	curClamped bool,
	relayMode bool,
) {
	beginHighResTimer()
	defer endHighResTimer()

	interval := time.Second / time.Duration(max(effFPS, 15))
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var (
		lastCaptured    *CapturedFrame
		lastSendAt      time.Time
		lastSecureState bool
		frameCount      int

		// GCC-lite adaptive bitrate controller state.
		baseTargetBPS = targetBPS
		liveBPS       = targetBPS
		minRTTMs      = 0.0
		lastFBSeq     uint64
		lastABRDrop   time.Time
		cleanSince    = time.Now()
	)

	for {
		select {
		case <-hs.ctx.Done():
			return
		case <-ticker.C:
		}

		// Apply hot stream configuration updates without disconnecting.
		hs.cfgMu.Lock()
		dirty := hs.cfgDirty
		desired := hs.desiredCfg
		hs.cfgDirty = false
		hs.cfgMu.Unlock()

		if dirty {
			newDisp := hs.engine.factory.DisplayInfo()
			if newDisp.Width > 0 && newDisp.Height > 0 {
				disp = newDisp
			}
			if cw, ch := capturer.NativeSize(); cw > 0 && ch > 0 {
				disp.Width, disp.Height = cw, ch
			}
			newW, newH := ComputeTargetDimensions(disp.Width, disp.Height, desired.Quality)
			newFPS, newClamped := ResolveTargetFPS(desired.FPS, disp.MaxFPS)
			newBPS := desired.BitrateKbps * 1000
			if newBPS <= 0 {
				newBPS = ComputeTargetBitrateBPS(newW, newH, newFPS, desired.Quality, desired.RelayMode)
			}

			sizeChanged := newW != effW || newH != effH
			rateChanged := newFPS != effFPS || newBPS != baseTargetBPS

			effW, effH, effFPS, targetBPS = newW, newH, newFPS, newBPS
			baseTargetBPS = targetBPS
			liveBPS = targetBPS
			minRTTMs = 0
			cleanSince = time.Now()
			relayMode = desired.RelayMode
			curQuality, curReqFPS, curClamped = desired.Quality, desired.FPS, newClamped

			if sizeChanged || rateChanged {
				if err := (*encoderPtr).Configure(effW, effH, effFPS, targetBPS); err != nil {
					_ = (*encoderPtr).Close()
					nextEnc, newErr := hs.engine.factory.NewEncoder(effW, effH, effFPS, targetBPS)
					if newErr != nil {
						nextEnc = NewJPEGEncoder(effW, effH, effFPS, targetBPS)
					}
					*encoderPtr = nextEnc
				}
				interval = time.Second / time.Duration(max(effFPS, 15))
				ticker.Reset(interval)
			}
			hs.forceKF.Store(true)

			stateMsg := StreamStateMessage{
				SessionID:       hs.sessionID,
				Quality:         curQuality,
				NativeWidth:     disp.Width,
				NativeHeight:    disp.Height,
				HostMaxFPS:      disp.MaxFPS,
				EffectiveWidth:  effW,
				EffectiveHeight: effH,
				EffectiveFPS:    effFPS,
				RequestedFPS:    curReqFPS,
				FPSClamped:      curClamped,
				BitrateKbps:     liveBPS / 1000,
				Codec:           (*encoderPtr).Name(),
				CaptureMode:     capturer.Mode(),
				ViewOnly:        hs.viewOnly.Load(),
				SecureDesktop:   lastSecureState,
			}
			_ = hs.sendControlJSON(MsgStreamState, stateMsg)
			hs.engine.updateSession(hs.sessionID, func(s *SessionSnapshot) {
				s.ViewOnly = stateMsg.ViewOnly
				s.Stats.Width = effW
				s.Stats.Height = effH
				s.Stats.TargetFPS = effFPS
				s.Stats.RequestedFPS = curReqFPS
				s.Stats.FPSClamped = curClamped
				s.Stats.HostMaxFPS = disp.MaxFPS
				s.Stats.NativeWidth = disp.Width
				s.Stats.NativeHeight = disp.Height
				s.Stats.Quality = curQuality
				s.Stats.Codec = (*encoderPtr).Name()
				s.Stats.CaptureMode = capturer.Mode()
			})
		}

		// Adaptive Bitrate Control (GCC-lite): react to RTT queue inflation, packet
		// loss, and NACK bursts via live ICodecAPI SetBitrate without encoder restarts.
		hs.fbMu.Lock()
		fbSeq := hs.fbSeq
		fb := hs.lastFB
		hs.fbMu.Unlock()
		if fbSeq != lastFBSeq {
			lastFBSeq = fbSeq
			now := time.Now()
			rttMs := float64(fb.RTTUs) / 1000.0
			if rttMs > 0 {
				if minRTTMs == 0 || rttMs < minRTTMs {
					minRTTMs = rttMs
				} else {
					minRTTMs = minRTTMs*0.998 + rttMs*0.002
				}
			}
			queueDelayMs := 0.0
			if rttMs > minRTTMs && minRTTMs > 0 {
				queueDelayMs = rttMs - minRTTMs
			}
			nacks := fb.NACKDelta + hs.nackBurstCnt.Swap(0)
			minBPS := max(500_000, baseTargetBPS/4)
			nextBPS := liveBPS

			if fb.LossPermille >= 80 || queueDelayMs >= 140 || nacks >= 28 {
				if now.Sub(lastABRDrop) >= 600*time.Millisecond {
					nextBPS = max(minBPS, liveBPS*68/100)
					lastABRDrop = now
					cleanSince = now
				}
			} else if fb.LossPermille >= 25 || queueDelayMs >= 55 || nacks >= 12 {
				if now.Sub(lastABRDrop) >= 750*time.Millisecond {
					nextBPS = max(minBPS, liveBPS*82/100)
					lastABRDrop = now
					cleanSince = now
				}
			} else if fb.LossPermille <= 5 && queueDelayMs < 20 && nacks == 0 {
				if liveBPS < baseTargetBPS && now.Sub(cleanSince) >= 1500*time.Millisecond {
					step := max(300_000, baseTargetBPS/10)
					nextBPS = min(baseTargetBPS, liveBPS+step)
					cleanSince = now
				}
			} else {
				cleanSince = now
			}

			if nextBPS != liveBPS {
				if (*encoderPtr).SetBitrate(nextBPS) == nil {
					liveBPS = nextBPS
				}
			}
		}

		// Capture desktop frame.
		waitMs := uint32(max(1, int(interval.Milliseconds()/2)))
		captured, capErr := capturer.Capture(waitMs)
		if capErr != nil {
			continue
		}
		if captured != nil && captured.SecureDesktop != lastSecureState {
			lastSecureState = captured.SecureDesktop
			_ = hs.sendControlJSON(MsgStreamState, StreamStateMessage{
				SessionID:       hs.sessionID,
				Quality:         curQuality,
				NativeWidth:     disp.Width,
				NativeHeight:    disp.Height,
				HostMaxFPS:      disp.MaxFPS,
				EffectiveWidth:  effW,
				EffectiveHeight: effH,
				EffectiveFPS:    effFPS,
				RequestedFPS:    curReqFPS,
				FPSClamped:      curClamped,
				BitrateKbps:     liveBPS / 1000,
				Codec:           (*encoderPtr).Name(),
				CaptureMode:     capturer.Mode(),
				ViewOnly:        hs.viewOnly.Load(),
				SecureDesktop:   lastSecureState,
			})
		}
		if captured != nil && captured.SecureDesktop {
			continue
		}

		needKF := hs.forceKF.Swap(false)
		// Emit IDR on first frame or explicit PLI/config change only (not every 2s,
		// which caused periodic giant keyframe spikes and high latency at 1080p/Native).
		if frameCount == 0 {
			needKF = true
		}

		if captured == nil || captured.Unchanged {
			// When desktop is static, avoid burning bandwidth; only re-emit if
			// a keyframe was explicitly requested or 750ms keepalive elapsed.
			if lastCaptured == nil || (!needKF && time.Since(lastSendAt) < 750*time.Millisecond) {
				continue
			}
			captured = lastCaptured
		} else {
			lastCaptured = captured
			// Handle runtime host display resolution changes cleanly.
			if captured.Width > 0 && captured.Height > 0 && (captured.Width != disp.Width || captured.Height != disp.Height) {
				disp.Width, disp.Height = captured.Width, captured.Height
				effW, effH = ComputeTargetDimensions(disp.Width, disp.Height, curQuality)
				if err := (*encoderPtr).Configure(effW, effH, effFPS, liveBPS); err != nil {
					_ = (*encoderPtr).Close()
					nextEnc, newErr := hs.engine.factory.NewEncoder(effW, effH, effFPS, liveBPS)
					if newErr != nil {
						nextEnc = NewJPEGEncoder(effW, effH, effFPS, liveBPS)
					}
					*encoderPtr = nextEnc
				}
				needKF = true
			}
		}

		if needKF {
			(*encoderPtr).ForceKeyFrame()
		}
		encoded, encErr := (*encoderPtr).Encode(captured, needKF)
		if encErr != nil {
			// Live fail-over: if HW/MF encoder errors mid-stream, drop to JPEG fallback
			// so the remote viewer never freezes on a black screen.
			if (*encoderPtr).CodecWire() != CodecWireJPEG {
				_ = (*encoderPtr).Close()
				*encoderPtr = NewJPEGEncoder(effW, effH, effFPS, liveBPS)
				_ = hs.sendControlJSON(MsgStreamState, StreamStateMessage{
					SessionID:       hs.sessionID,
					Quality:         curQuality,
					NativeWidth:     disp.Width,
					NativeHeight:    disp.Height,
					HostMaxFPS:      disp.MaxFPS,
					EffectiveWidth:  effW,
					EffectiveHeight: effH,
					EffectiveFPS:    effFPS,
					RequestedFPS:    curReqFPS,
					FPSClamped:      curClamped,
					BitrateKbps:     liveBPS / 1000,
					Codec:           (*encoderPtr).Name(),
					CaptureMode:     capturer.Mode(),
					ViewOnly:        hs.viewOnly.Load(),
				})
				encoded, encErr = (*encoderPtr).Encode(captured, true)
			}
			if encErr != nil {
				continue
			}
		}
		if encoded == nil || len(encoded.Data) == 0 {
			continue
		}

		hs.udpMu.RLock()
		target := hs.udpTarget
		hs.udpMu.RUnlock()
		if target == nil {
			continue
		}

		frameID := hs.frameIDSeq.Add(1)
		pkts, fragErr := FragmentFrame(
			hs.sessionTag,
			func() uint32 { return hs.udpSeq.Add(1) },
			frameID,
			encoded.CodecWire,
			encoded.KeyFrame,
			uint16(encoded.Width),
			uint16(encoded.Height),
			encoded.EncodeUs,
			encoded.Data,
		)
		if fragErr != nil {
			continue
		}

		// Store in short ring buffer for low-latency NACK retransmission.
		hs.ringMu.Lock()
		hs.ring[frameID%hostRetransmitRingSize] = cachedFramePackets{
			frameID: frameID,
			pkts:    pkts,
		}
		hs.ringMu.Unlock()

		select {
		case hs.sendCh <- pacedFrame{
			pkts:          pkts,
			target:        target,
			frameInterval: interval,
			keyFrame:      encoded.KeyFrame,
			relayMode:     relayMode,
		}:
		case <-hs.ctx.Done():
			return
		}
		lastSendAt = time.Now()
		frameCount++
	}
}

func extractRemoteIP(addr net.Addr) (netip.Addr, error) {
	if addr == nil {
		return netip.Addr{}, errors.New("missing remote address")
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}

func verifyIncomingSender(peerCtx PeerContext, remoteIP netip.Addr, offer SessionOfferMessage) (clientapi.Device, error) {
	if peerCtx.NetworkID != "" && offer.NetworkID != peerCtx.NetworkID {
		return clientapi.Device{}, errors.New("network_id mismatch")
	}
	if peerCtx.LocalDeviceID != "" && offer.ReceiverDeviceID != peerCtx.LocalDeviceID {
		return clientapi.Device{}, errors.New("receiver_device_id mismatch")
	}
	for _, peer := range peerCtx.Peers {
		if peer.ID != offer.SenderDeviceID {
			continue
		}
		peerIP, err := netip.ParseAddr(strings.TrimSpace(peer.VirtualIP))
		if err != nil {
			return clientapi.Device{}, errors.New("peer has invalid virtual IP")
		}
		if peerIP.Unmap() != remoteIP.Unmap() {
			return clientapi.Device{}, fmt.Errorf("sender IP %s does not match device %s (%s)", remoteIP, peer.ID, peerIP)
		}
		return peer, nil
	}
	return clientapi.Device{}, fmt.Errorf("unknown sender device %q", offer.SenderDeviceID)
}

package remotedesktop

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/plugins"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

type mockCapturer struct {
	w, h  int
	seq   atomic.Int32
	bgra  []byte
	close atomic.Bool
}

func newMockCapturer(w, h int) *mockCapturer {
	buf := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			buf[off+0] = byte((x * 255) / max(w, 1))
			buf[off+1] = byte((y * 255) / max(h, 1))
			buf[off+2] = 180
			buf[off+3] = 255
		}
	}
	return &mockCapturer{w: w, h: h, bgra: buf}
}

func (m *mockCapturer) Mode() string             { return "MOCK-DXGI" }
func (m *mockCapturer) NativeSize() (int, int)   { return m.w, m.h }
func (m *mockCapturer) Close() error             { m.close.Store(true); return nil }
func (m *mockCapturer) Capture(_ uint32) (*CapturedFrame, error) {
	n := m.seq.Add(1)
	cp := make([]byte, len(m.bgra))
	copy(cp, m.bgra)
	cp[0] = byte(n)
	return &CapturedFrame{
		Width:       m.w,
		Height:      m.h,
		Stride:      m.w * 4,
		BGRA:        cp,
		CaptureMode: m.Mode(),
	}, nil
}

type mockInjector struct {
	mu       sync.Mutex
	events   []InputEvent
	released int
}

func (m *mockInjector) Inject(ev InputEvent) error {
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
	return nil
}

func (m *mockInjector) ReleaseAll() {
	m.mu.Lock()
	m.released++
	m.mu.Unlock()
}

func (m *mockInjector) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

type mockClipboard struct {
	mu   sync.Mutex
	seq  uint32
	text string
}

func (c *mockClipboard) Sequence() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seq
}

func (c *mockClipboard) ReadText() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.text, nil
}

func (c *mockClipboard) WriteText(text string) error {
	c.mu.Lock()
	c.text = text
	c.seq++
	c.mu.Unlock()
	return nil
}

type mockFactory struct {
	disp     DisplayInfo
	injector *mockInjector
	clip     *mockClipboard
}

func (f *mockFactory) DisplayInfo() DisplayInfo { return f.disp }
func (f *mockFactory) NewCapturer() (ScreenCapturer, error) {
	return newMockCapturer(f.disp.Width, f.disp.Height), nil
}
func (f *mockFactory) NewEncoder(w, h, fps, bps int) (VideoEncoder, error) {
	return NewJPEGEncoder(w, h, fps, bps), nil
}
func (f *mockFactory) NewDecoder() (VideoDecoder, error) { return NewJPEGDecoder(), nil }
func (f *mockFactory) NewInputInjector() InputInjector   { return f.injector }
func (f *mockFactory) NewClipboard() ClipboardIO         { return f.clip }

func TestDimensionsAndFPSAdaptation(t *testing.T) {
	w, h := ComputeTargetDimensions(2560, 1440, Quality720p)
	if w != 1280 || h != 720 {
		t.Fatalf("2560x1440 -> 720p = %dx%d, want 1280x720", w, h)
	}
	w, h = ComputeTargetDimensions(1920, 1080, Quality360p)
	if w != 640 || h != 360 {
		t.Fatalf("1920x1080 -> 360p = %dx%d, want 640x360", w, h)
	}
	// Never upscale above native.
	w, h = ComputeTargetDimensions(1280, 720, Quality1080p)
	if w != 1280 || h != 720 {
		t.Fatalf("1280x720 -> 1080p should clamp to native, got %dx%d", w, h)
	}
	// Native keeps full resolution.
	w, h = ComputeTargetDimensions(3840, 2160, QualityNative)
	if w != 3840 || h != 2160 {
		t.Fatalf("3840x2160 -> native = %dx%d", w, h)
	}

	// FPS auto-adapt to host max refresh rate.
	eff, clamped := ResolveTargetFPS(FPSMax, 144)
	if eff != 144 || clamped {
		t.Fatalf("FPSMax on 144Hz = (%d, %v), want (144, false)", eff, clamped)
	}
	eff, clamped = ResolveTargetFPS(FPS120, 60)
	if eff != 60 || !clamped {
		t.Fatalf("120fps on 60Hz = (%d, %v), want (60, true)", eff, clamped)
	}
	eff, clamped = ResolveTargetFPS(FPS90, 144)
	if eff != 90 || clamped {
		t.Fatalf("90fps on 144Hz = (%d, %v), want (90, false)", eff, clamped)
	}
}

func TestConfigPersistenceAndIndependentAutoAccept(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "remote-desktop", "config.json")
	cfg := DefaultConfig().WithAddedAutoAcceptDevice("dev-alice")
	cfg.AutoAcceptEnabled = true
	cfg.DefaultQuality = Quality720p
	cfg.DefaultFPS = FPS120
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig = %v", err)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig = %v", err)
	}
	if !loaded.ShouldAutoAccept("dev-alice") || loaded.ShouldAutoAccept("dev-bob") {
		t.Fatalf("unexpected ShouldAutoAccept results: %+v", loaded)
	}
	if loaded.DefaultQuality != Quality720p || loaded.DefaultFPS != FPS120 {
		t.Fatalf("unexpected defaults: %+v", loaded)
	}
	loaded = loaded.WithRemovedAutoAcceptDevice("dev-alice")
	if loaded.ShouldAutoAccept("dev-alice") || len(loaded.AutoAcceptDeviceIDs) != 0 {
		t.Fatalf("expected dev-alice removed: %+v", loaded)
	}
}

func TestUDPFragmentationReassemblyNACKAndTelemetry(t *testing.T) {
	payload := make([]byte, MaxUDPFragmentPayload*3+123)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	var seq atomic.Uint32
	pkts, err := FragmentFrame(0x1122334455667788, func() uint32 { return seq.Add(1) }, 7, CodecWireH264, true, 1280, 720, 2400, payload)
	if err != nil {
		t.Fatalf("FragmentFrame = %v", err)
	}
	if len(pkts) != 4 {
		t.Fatalf("len(pkts) = %d, want 4", len(pkts))
	}
	for i, p := range pkts {
		if len(p) > MaxUDPPacketSize {
			t.Fatalf("pkt[%d] len=%d exceeds MTU-safe %d", i, len(p), MaxUDPPacketSize)
		}
	}

	reasm := NewFrameReassembler()
	tracker := NewTelemetryTracker()
	t0 := time.Now()

	// Deliver fragments 0, 1, 3 (drop fragment 2 temporarily).
	for _, idx := range []int{0, 1, 3} {
		hdr, body, pErr := ParseUDPPacket(pkts[idx])
		if pErr != nil {
			t.Fatal(pErr)
		}
		tracker.RecordUDPPacket(hdr.SeqNum, len(pkts[idx]), t0)
		if frame, _ := reasm.Push(hdr, body, t0); frame != nil {
			t.Fatal("frame should not complete before missing fragment arrives")
		}
	}

	// Collect NACK after 15ms -> should request fragment 2 of frame 7.
	nacks, expired := reasm.CollectNacksAndExpire(t0.Add(15*time.Millisecond), 20*time.Millisecond)
	if expired || len(nacks) != 1 || nacks[0].FrameID != 7 || nacks[0].FragIdx != 2 {
		t.Fatalf("unexpected NACKs: nacks=%+v expired=%v", nacks, expired)
	}

	// Check packet loss > 0 before retransmission, then 0 after retransmission.
	_, _, _, lossBefore, _, _, _, _ := tracker.Snapshot(t0.Add(20 * time.Millisecond))
	if lossBefore <= 0 {
		t.Fatalf("expected non-zero loss before retransmit, got %v", lossBefore)
	}

	// Deliver retransmitted fragment 2 -> completes frame and clears loss.
	hdr2, body2, _ := ParseUDPPacket(pkts[2])
	tracker.RecordUDPPacket(hdr2.SeqNum, len(pkts[2]), t0.Add(25*time.Millisecond))
	frame, _ := reasm.Push(hdr2, body2, t0.Add(25*time.Millisecond))
	if frame == nil || !slices.Equal(frame.Data, payload) || frame.Width != 1280 || frame.Height != 720 || !frame.KeyFrame {
		t.Fatalf("assembled frame mismatch: %+v", frame)
	}
	tracker.RecordRTT(12 * time.Millisecond)
	tracker.RecordRenderedFrame(frame.EncodeUs, 1.5, true, t0.Add(30*time.Millisecond))
	rtt, bps, fps, lossAfter, encMs, decMs, _, kfs := tracker.Snapshot(t0.Add(40 * time.Millisecond))
	if rtt < 11.5 || bps <= 0 || fps != 1 || lossAfter != 0 || encMs < 2.0 || decMs < 1.0 || kfs != 1 {
		t.Fatalf("unexpected telemetry: rtt=%v bps=%d fps=%v loss=%v enc=%v dec=%v kf=%d", rtt, bps, fps, lossAfter, encMs, decMs, kfs)
	}
}

func TestEndToEndLoopbackStreamHotSwitchInputClipboardAndBatch(t *testing.T) {
	hostInjector := &mockInjector{}
	hostClip := &mockClipboard{}
	ctrlClip := &mockClipboard{}

	hostFactory := &mockFactory{
		disp:     DisplayInfo{Width: 640, Height: 360, MaxFPS: 144, MonitorNum: 1},
		injector: hostInjector,
		clip:     hostClip,
	}
	ctrlFactory := &mockFactory{
		disp:     DisplayInfo{Width: 640, Height: 360, MaxFPS: 60, MonitorNum: 1},
		injector: &mockInjector{},
		clip:     ctrlClip,
	}

	hostEngine, err := NewEngine(EngineOptions{
		ConfigPath:        filepath.Join(t.TempDir(), "host.json"),
		ListenControlAddr: "127.0.0.1:0",
		ListenMediaAddr:   "127.0.0.1:0",
		Factory:           hostFactory,
		OnIncomingRequest: func(_ context.Context, req IncomingRequest) (Decision, error) {
			if req.SenderDeviceID == "dev-ctrl" {
				return DecisionAcceptAndTrust, nil
			}
			return DecisionReject, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hostEngine.Close()

	if err := hostEngine.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{}); err != nil {
		t.Fatal(err)
	}
	if err := hostEngine.SetPeerContext(PeerContext{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-host",
		LocalName:      "HostPC",
		LocalVirtualIP: "127.0.0.1",
		Peers: []clientapi.Device{
			{ID: "dev-ctrl", Name: "CtrlPC", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDRemoteDesktop}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	ctrlEngine, err := NewEngine(EngineOptions{
		ConfigPath:         filepath.Join(t.TempDir(), "ctrl.json"),
		LocalMediaBindHost: "127.0.0.1",
		Factory:            ctrlFactory,
		PeerControlAddrResolver: func(peer clientapi.Device) string {
			if peer.ID == "dev-host" {
				return hostEngine.ListenControlAddr()
			}
			return ""
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlEngine.Close()

	if err := ctrlEngine.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{}); err != nil {
		t.Fatal(err)
	}
	hostPeer := clientapi.Device{
		ID:               "dev-host",
		Name:             "HostPC",
		VirtualIP:        "127.0.0.1",
		Online:           true,
		InstalledPlugins: []string{core.PluginIDRemoteDesktop},
	}
	noPluginPeer := clientapi.Device{
		ID:               "dev-noplugin",
		Name:             "NoPluginPC",
		VirtualIP:        "10.240.0.99",
		Online:           true,
		InstalledPlugins: []string{core.PluginIDFileTransfer},
	}
	if err := ctrlEngine.SetPeerContext(PeerContext{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-ctrl",
		LocalName:      "CtrlPC",
		LocalVirtualIP: "127.0.0.1",
		Peers:          []clientapi.Device{hostPeer, noPluginPeer},
		PeerPaths:      map[string]string{"dev-host": "direct UDP"},
	}); err != nil {
		t.Fatal(err)
	}

	// Batch request: one valid peer + one peer missing remote-desktop plugin.
	results, err := ctrlEngine.RequestControl(context.Background(), []clientapi.Device{hostPeer, noPluginPeer}, StreamConfig{
		Quality: QualityNative,
		FPS:     FPSMax, // Auto adapt to host's 144Hz
	})
	if err != nil {
		t.Fatalf("RequestControl = %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("len(results) = %d, want 2", len(results))
	}
	if results[0].Error != nil || results[0].Session == nil {
		t.Fatalf("hostPeer connect failed: %+v", results[0])
	}
	if !errors.Is(results[1].Error, plugins.ErrPeerPluginNotInstalled) {
		t.Fatalf("noPluginPeer error = %v, want ErrPeerPluginNotInstalled", results[1].Error)
	}

	sess := results[0].Session
	defer sess.Disconnect(ReasonUserClosed)

	// Host should have auto-trusted dev-ctrl due to DecisionAcceptAndTrust.
	if !hostEngine.Config().ShouldAutoAccept("dev-ctrl") {
		t.Fatal("expected dev-ctrl to be persisted in host auto-accept allowlist")
	}
	if activeIn := hostEngine.ActiveIncomingSessions(); len(activeIn) != 1 {
		t.Fatalf("expected 1 active incoming session on host, got %d", len(activeIn))
	}

	// Wait for at least one decoded frame & RTT measurement.
	frameCh := make(chan *DecodedFrame, 4)
	sess.SetCallbacks(func(f *DecodedFrame) {
		select {
		case frameCh <- f:
		default:
		}
	}, nil, nil)

	select {
	case f := <-frameCh:
		if f.Width != 640 || f.Height != 360 || len(f.BGRA) != 640*360*4 {
			t.Fatalf("unexpected first frame: %dx%d len=%d", f.Width, f.Height, len(f.BGRA))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first remote desktop frame")
	}

	// Verify FPS auto-adapted to 144Hz.
	st := sess.Stats()
	if st.HostMaxFPS != 144 || st.TargetFPS != 144 {
		t.Fatalf("expected auto-adapted 144fps, got hostMax=%d target=%d", st.HostMaxFPS, st.TargetFPS)
	}

	// Hot-switch quality & FPS to 360p @ 30fps without disconnecting.
	if err := sess.UpdateStreamConfig(StreamConfig{Quality: Quality360p, FPS: FPS30}); err != nil {
		t.Fatalf("UpdateStreamConfig = %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.Stats().TargetFPS == FPS30 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sess.Stats().TargetFPS != FPS30 {
		t.Fatalf("expected hot-switched target FPS 30, got %d", sess.Stats().TargetFPS)
	}

	// Forward mouse & keyboard input and verify delivery on host.
	sess.SendInput(InputEvent{Kind: InputMouseMove, X: 32768, Y: 32768})
	sess.SendInput(InputEvent{Kind: InputKeyDown, VKey: 0x41})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && hostInjector.count() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	if hostInjector.count() < 2 {
		t.Fatalf("expected >=2 injected input events on host, got %d", hostInjector.count())
	}

	// Verify clipboard sync Controller -> Host.
	if err := sess.SendClipboard("TLAN-RD-Clipboard-Test"); err != nil {
		t.Fatalf("SendClipboard = %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if txt, _ := hostClip.ReadText(); txt == "TLAN-RD-Clipboard-Test" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if txt, _ := hostClip.ReadText(); txt != "TLAN-RD-Clipboard-Test" {
		t.Fatalf("host clipboard = %q, want TLAN-RD-Clipboard-Test", txt)
	}
}

func TestScaleBGRAToNV12BilinearAndBT709CroppedRoundtrip(t *testing.T) {
	// 1. Verify BT.709 color roundtrip on solid red, green, blue, white, gray blocks (same size).
	w, h := 64, 64
	src := make([]byte, w*h*4)
	colors := [][3]byte{
		{20, 20, 240},   // B, G, R -> Red
		{20, 235, 20},   // Green
		{240, 20, 20},   // Blue
		{245, 245, 245}, // White
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := colors[(x/16)%len(colors)]
			off := (y*w + x) * 4
			src[off+0], src[off+1], src[off+2], src[off+3] = c[0], c[1], c[2], 255
		}
	}
	nv12 := make([]byte, w*h*3/2)
	ScaleBGRAToNV12(src, w, h, w*4, nv12, w, h)
	// Test direct cropped decode (64x60 from 64x64 coded NV12).
	dst := make([]byte, w*60*4)
	NV12ToBGRACropped(nv12, w, h, w, w, 60, dst)
	for i, want := range colors {
		cx := i*16 + 8
		cy := 30
		off := (cy*w + cx) * 4
		for ch := 0; ch < 3; ch++ {
			diff := int(dst[off+ch]) - int(want[ch])
			if diff < 0 {
				diff = -diff
			}
			if diff > 8 {
				t.Fatalf("BT.709 roundtrip color[%d] ch=%d got=%d want=%d", i, ch, dst[off+ch], want[ch])
			}
		}
	}

	// 2. Verify bilinear downscaling produces smooth intermediate luma (not nearest-neighbor aliasing)
	// on a high-frequency vertical checkerboard pattern (src 128x64 -> dst 64x32).
	hi := make([]byte, 128*64*4)
	for y := 0; y < 64; y++ {
		for x := 0; x < 128; x++ {
			val := byte(240)
			if (x & 1) == 1 {
				val = 20
			}
			off := (y*128 + x) * 4
			hi[off+0], hi[off+1], hi[off+2], hi[off+3] = val, val, val, 255
		}
	}
	loNV12 := make([]byte, 64*32*3/2)
	ScaleBGRAToNV12(hi, 128, 64, 128*4, loNV12, 64, 32)
	// With 2:1 midpoint bilinear, every pixel averages white(240) + dark(20) -> mid gray (~130 -> Y ~ 128).
	// Nearest-neighbor would have sampled ONLY 240 (Y ~ 222) or ONLY 20 (Y ~ 33).
	ySample := int(loNV12[16*64+32])
	if ySample < 95 || ySample > 160 {
		t.Fatalf("expected bilinear midpoint gray Y in [95..160], got %d (aliasing!)", ySample)
	}
}

func TestUDPFeedbackCodecRoundtrip(t *testing.T) {
	in := FeedbackMetrics{
		RTTUs:        28450,
		LossPermille: 35,
		RecvBPS:      9_500_000,
		NACKDelta:    7,
	}
	raw := EncodeFeedbackPayload(in)
	got, ok := DecodeFeedbackPayload(raw)
	if !ok || got != in {
		t.Fatalf("DecodeFeedbackPayload = (%+v, %v), want (%+v, true)", got, ok, in)
	}
}

func TestSessionSurvivesIdleBeyondControlReadTimeout(t *testing.T) {
	hostFactory := &mockFactory{
		disp:     DisplayInfo{Width: 320, Height: 180, MaxFPS: 60, MonitorNum: 1},
		injector: &mockInjector{},
		clip:     &mockClipboard{},
	}
	ctrlFactory := &mockFactory{
		disp:     DisplayInfo{Width: 320, Height: 180, MaxFPS: 60, MonitorNum: 1},
		injector: &mockInjector{},
		clip:     &mockClipboard{},
	}

	hostEngine, err := NewEngine(EngineOptions{
		ConfigPath:               filepath.Join(t.TempDir(), "host.json"),
		ListenControlAddr:        "127.0.0.1:0",
		ListenMediaAddr:          "127.0.0.1:0",
		Factory:                  hostFactory,
		ControlHeartbeatInterval: 35 * time.Millisecond,
		ControlReadTimeout:       120 * time.Millisecond,
		OnIncomingRequest: func(_ context.Context, _ IncomingRequest) (Decision, error) {
			return DecisionAccept, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hostEngine.Close()

	if err := hostEngine.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{}); err != nil {
		t.Fatal(err)
	}
	if err := hostEngine.SetPeerContext(PeerContext{
		Connected:      true,
		NetworkID:      "net-hb",
		LocalDeviceID:  "dev-host",
		LocalName:      "HostPC",
		LocalVirtualIP: "127.0.0.1",
		Peers: []clientapi.Device{
			{ID: "dev-ctrl", Name: "CtrlPC", VirtualIP: "127.0.0.1", Online: true, InstalledPlugins: []string{core.PluginIDRemoteDesktop}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	ctrlEngine, err := NewEngine(EngineOptions{
		ConfigPath:               filepath.Join(t.TempDir(), "ctrl.json"),
		LocalMediaBindHost:       "127.0.0.1",
		Factory:                  ctrlFactory,
		ControlHeartbeatInterval: 35 * time.Millisecond,
		ControlReadTimeout:       120 * time.Millisecond,
		PeerControlAddrResolver: func(_ clientapi.Device) string {
			return hostEngine.ListenControlAddr()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlEngine.Close()

	if err := ctrlEngine.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{}); err != nil {
		t.Fatal(err)
	}
	hostPeer := clientapi.Device{
		ID:               "dev-host",
		Name:             "HostPC",
		VirtualIP:        "127.0.0.1",
		Online:           true,
		InstalledPlugins: []string{core.PluginIDRemoteDesktop},
	}
	if err := ctrlEngine.SetPeerContext(PeerContext{
		Connected:      true,
		NetworkID:      "net-hb",
		LocalDeviceID:  "dev-ctrl",
		LocalName:      "CtrlPC",
		LocalVirtualIP: "127.0.0.1",
		Peers:          []clientapi.Device{hostPeer},
	}); err != nil {
		t.Fatal(err)
	}

	results, err := ctrlEngine.RequestControl(context.Background(), []clientapi.Device{hostPeer}, StreamConfig{
		Quality:  Quality360p,
		FPS:      FPS30,
		ViewOnly: true, // zero TCP input events sent
	})
	if err != nil || len(results) != 1 || results[0].Error != nil || results[0].Session == nil {
		t.Fatalf("RequestControl failed: err=%v results=%+v", err, results)
	}
	sess := results[0].Session
	defer sess.Disconnect(ReasonUserClosed)

	var closeReason atomic.Value
	sess.SetCallbacks(nil, nil, func(reason string) {
		closeReason.Store(reason)
	})

	// Sleep > 3.5x ControlReadTimeout with zero user input, config changes, or clipboard activity.
	time.Sleep(430 * time.Millisecond)

	if sess.Closed() {
		t.Fatalf("session disconnected unexpectedly during idle period (reason=%v)", closeReason.Load())
	}
	if activeIn := hostEngine.ActiveIncomingSessions(); len(activeIn) != 1 {
		t.Fatalf("expected host session still active after idle period, got %d", len(activeIn))
	}
}

func TestSessionUDPLivenessFallbackAndDeadPeerDetection(t *testing.T) {
	// Helper that spins up a minimal peer accepting TLRD/1 TCP handshake without
	// sending any TCP MsgHeartbeat frames. When replyUDP is true, it echoes UDP
	// Ping->Pong (simulating an older peer); when false, both TCP and UDP go silent.
	runCase := func(t *testing.T, replyUDP bool, readTimeout, waitDur time.Duration) (closed bool, reason string) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udpSock, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer udpSock.Close()
		hostUDPPort := udpSock.LocalAddr().(*net.UDPAddr).Port

		doneCh := make(chan struct{})
		defer close(doneCh)

		if replyUDP {
			go func() {
				buf := make([]byte, 2048)
				for {
					_ = udpSock.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
					n, from, rErr := udpSock.ReadFromUDP(buf)
					if rErr != nil {
						select {
						case <-doneCh:
							return
						default:
							continue
						}
					}
					hdr, payload, pErr := ParseUDPPacket(buf[:n])
					if pErr == nil && hdr.Type == UDPPing {
						pong := MarshalUDPPacket(nil, UDPPacketHeader{
							Type:       UDPPong,
							SessionTag: hdr.SessionTag,
							SeqNum:     hdr.SeqNum,
						}, payload)
						_, _ = udpSock.WriteToUDP(pong, from)
					}
				}
			}()
		}

		go func() {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			defer conn.Close()
			if err := readControlPreamble(conn); err != nil {
				return
			}
			msgType, payload, err := readControlFrame(conn, MaxControlFrameSize)
			if err != nil || msgType != MsgSessionOffer {
				return
			}
			var offer SessionOfferMessage
			if json.Unmarshal(payload, &offer) != nil {
				return
			}
			_ = writeControlJSON(conn, MsgSessionDecision, SessionDecisionMessage{
				SessionID:       offer.SessionID,
				Accepted:        true,
				HostUDPPort:     hostUDPPort,
				NativeWidth:     320,
				NativeHeight:    180,
				HostMaxFPS:      60,
				EffectiveWidth:  320,
				EffectiveHeight: 180,
				EffectiveFPS:    30,
				Codec:           "JPEG",
				CaptureMode:     "Mock",
			})
			// Drain incoming frames silently without sending any TCP frames back.
			for {
				_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				if _, _, rErr := readControlFrame(conn, MaxControlFrameSize); rErr != nil {
					var netErr net.Error
					if errors.As(rErr, &netErr) && netErr.Timeout() {
						select {
						case <-doneCh:
							return
						default:
							continue
						}
					}
					return
				}
			}
		}()

		ctrlEngine, err := NewEngine(EngineOptions{
			ConfigPath:               filepath.Join(t.TempDir(), "ctrl.json"),
			LocalMediaBindHost:       "127.0.0.1",
			Factory:                  &mockFactory{disp: DisplayInfo{Width: 320, Height: 180, MaxFPS: 60}, injector: &mockInjector{}, clip: &mockClipboard{}},
			ControlHeartbeatInterval: 10 * time.Second,
			ControlReadTimeout:       readTimeout,
			PeerControlAddrResolver: func(_ clientapi.Device) string {
				return ln.Addr().String()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ctrlEngine.Close()
		if err := ctrlEngine.Enable(context.Background(), "", pluginsdk.ContextUpdateParams{}); err != nil {
			t.Fatal(err)
		}
		hostPeer := clientapi.Device{
			ID:               "dev-host",
			Name:             "LegacyHost",
			VirtualIP:        "127.0.0.1",
			Online:           true,
			InstalledPlugins: []string{core.PluginIDRemoteDesktop},
		}
		_ = ctrlEngine.SetPeerContext(PeerContext{
			Connected:      true,
			NetworkID:      "net-compat",
			LocalDeviceID:  "dev-ctrl",
			LocalName:      "CtrlPC",
			LocalVirtualIP: "127.0.0.1",
			Peers:          []clientapi.Device{hostPeer},
		})

		res, err := ctrlEngine.RequestControl(context.Background(), []clientapi.Device{hostPeer}, StreamConfig{Quality: Quality360p, FPS: FPS30})
		if err != nil || len(res) != 1 || res[0].Error != nil || res[0].Session == nil {
			t.Fatalf("RequestControl failed: err=%v res=%+v", err, res)
		}
		sess := res[0].Session
		defer sess.Disconnect(ReasonUserClosed)

		reasonCh := make(chan string, 1)
		sess.SetCallbacks(nil, nil, func(r string) {
			select {
			case reasonCh <- r:
			default:
			}
		})

		select {
		case r := <-reasonCh:
			return true, r
		case <-time.After(waitDur):
			return sess.Closed(), ""
		}
	}

	// 1. Legacy peer with no TCP heartbeat but live UDP Pong (every 400ms) must stay connected across > 2x readTimeout.
	if closed, reason := runCase(t, true, 550*time.Millisecond, 1250*time.Millisecond); closed {
		t.Fatalf("expected session with live UDP liveness to stay open, closed with reason=%q", reason)
	}
	// 2. Truly silent peer (neither TCP heartbeat nor UDP packets) must time out cleanly.
	if closed, reason := runCase(t, false, 150*time.Millisecond, 600*time.Millisecond); !closed || reason != "connection_lost" {
		t.Fatalf("expected silent peer to time out with connection_lost, got closed=%v reason=%q", closed, reason)
	}
}

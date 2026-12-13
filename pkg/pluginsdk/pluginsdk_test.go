package pluginsdk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

func TestFramingRoundTripAndLimits(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"plugin/initialize"}`)
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(bufio.NewReader(&buf))
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("ReadFrame = %q, want %q", got, payload)
	}

	// Extra headers (e.g. Content-Type) are tolerated.
	extra := "Content-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\n\r\n{}"
	got, err = ReadFrame(bufio.NewReader(bytes.NewBufferString(extra)))
	if err != nil || string(got) != "{}" {
		t.Fatalf("ReadFrame with extra header = %q, %v", got, err)
	}

	// Oversized header is rejected.
	tooBig := "Content-Length: 99999999\r\n\r\n{}"
	if _, err := ReadFrame(bufio.NewReader(bytes.NewBufferString(tooBig))); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	// Oversized write is rejected.
	oversized := make([]byte, MaxFrameSize+1)
	if err := WriteFrame(&buf, oversized); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("WriteFrame expected ErrFrameTooLarge, got %v", err)
	}

	// Missing Content-Length header is rejected.
	if _, err := ReadFrame(bufio.NewReader(bytes.NewBufferString("X-Other: 1\r\n\r\n{}"))); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader, got %v", err)
	}
}

type mockHandler struct {
	mu           sync.Mutex
	initialized  InitializeParams
	lastContext  ContextUpdateParams
	shutdownSeen bool
}

func (m *mockHandler) Initialize(_ context.Context, _ *HostClient, params InitializeParams) (InitializeResult, error) {
	m.mu.Lock()
	m.initialized = params
	m.mu.Unlock()
	return InitializeResult{
		OK:              true,
		ManifestVersion: "1.0.0",
		Capabilities:    []string{"ui.notify", "ui.consent"},
		ListenPorts:     []PortSpec{{Proto: "tcp", Port: 19450, Name: "demo"}},
	}, nil
}

func (m *mockHandler) ContextUpdate(_ context.Context, _ *HostClient, params ContextUpdateParams) error {
	m.mu.Lock()
	m.lastContext = params
	m.mu.Unlock()
	return nil
}

func (m *mockHandler) InvokeAction(ctx context.Context, host *HostClient, params InvokeActionParams) (InvokeActionResult, error) {
	if params.ActionID == "fail_me" {
		return InvokeActionResult{}, errors.New("intentional failure")
	}
	if err := host.Notify(ctx, NotifyParams{Level: "info", Title: "Hello", Message: "Starting action"}); err != nil {
		return InvokeActionResult{}, err
	}
	if err := host.Progress(ctx, ProgressParams{TaskID: "t1", BytesDone: 50, BytesTotal: 100}); err != nil {
		return InvokeActionResult{}, err
	}
	consent, err := host.RequestConsent(ctx, ConsentRequest{
		Title:    "Confirm",
		Message:  "Allow demo action?",
		PeerID:   "dev-peer1",
		PeerName: "Peer 1",
	})
	if err != nil {
		return InvokeActionResult{}, err
	}
	results := make(map[string]ActionResult, len(params.TargetDeviceIDs))
	for _, id := range params.TargetDeviceIDs {
		results[id] = ActionResult{OK: consent.Decision == ConsentAccept, Message: consent.Decision}
	}
	return InvokeActionResult{OK: consent.Decision == ConsentAccept, Results: results}, nil
}

func (m *mockHandler) Shutdown(_ context.Context) error {
	m.mu.Lock()
	m.shutdownSeen = true
	m.mu.Unlock()
	return nil
}

func TestBidirectionalServerAndHostCallbacks(t *testing.T) {
	hostToPluginR, hostToPluginW := io.Pipe()
	pluginToHostR, pluginToHostW := io.Pipe()
	defer hostToPluginR.Close()
	defer hostToPluginW.Close()
	defer pluginToHostR.Close()
	defer pluginToHostW.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	handler := &mockHandler{}
	srv := NewServer(handler)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, hostToPluginR, pluginToHostW)
	}()

	var mu sync.Mutex
	var notifications []NotifyParams
	var progresses []ProgressParams
	var consentReq ConsentRequest

	hostConn := NewConn(pluginToHostR, hostToPluginW, func(_ context.Context, method string, params json.RawMessage) (any, error) {
		switch method {
		case MethodHostRequestConsent:
			var req ConsentRequest
			if err := json.Unmarshal(params, &req); err != nil {
				return nil, err
			}
			mu.Lock()
			consentReq = req
			mu.Unlock()
			return ConsentResponse{Decision: ConsentAccept}, nil
		case MethodHostNotify:
			var n NotifyParams
			_ = json.Unmarshal(params, &n)
			mu.Lock()
			notifications = append(notifications, n)
			mu.Unlock()
			return map[string]bool{"ok": true}, nil
		case MethodHostProgress:
			var p ProgressParams
			_ = json.Unmarshal(params, &p)
			mu.Lock()
			progresses = append(progresses, p)
			mu.Unlock()
			return map[string]bool{"ok": true}, nil
		default:
			return nil, &RPCError{Code: CodeMethodNotFound, Message: method}
		}
	})
	hostDone := make(chan error, 1)
	go func() {
		hostDone <- hostConn.Serve(ctx)
	}()

	// 1. Initialize
	var initRes InitializeResult
	err := hostConn.Call(ctx, MethodInitialize, InitializeParams{
		APIVersion:  APIVersion,
		HostVersion: "1.5.0",
		PluginDir:   "/plugins/demo",
		DataDir:     "/plugins/demo",
		VirtualIP:   "10.240.0.2",
	}, &initRes)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if !initRes.OK || initRes.ManifestVersion != "1.0.0" {
		t.Fatalf("unexpected init result: %+v", initRes)
	}

	// 2. ContextUpdate
	if err := hostConn.Call(ctx, MethodContextUpdate, ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-self",
		LocalVirtualIP: "10.240.0.2",
		Peers:          []PeerInfo{{ID: "dev-peer1", Name: "Peer 1", VirtualIP: "10.240.0.3", Online: true}},
	}, nil); err != nil {
		t.Fatalf("contextUpdate: %v", err)
	}

	// 3. InvokeAction with nested host/requestConsent + host/notify + host/progress
	var invokeRes InvokeActionResult
	err = hostConn.Call(ctx, MethodInvokeAction, InvokeActionParams{
		ActionID:        "demo_action",
		TargetDeviceIDs: []string{"dev-peer1"},
	}, &invokeRes)
	if err != nil {
		t.Fatalf("invokeAction: %v", err)
	}
	if !invokeRes.OK || !invokeRes.Results["dev-peer1"].OK {
		t.Fatalf("unexpected invoke result: %+v", invokeRes)
	}

	// 4. Unknown method returns JSON-RPC MethodNotFound
	err = hostConn.Call(ctx, "plugin/doesNotExist", nil, nil)
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != CodeMethodNotFound {
		t.Fatalf("expected MethodNotFound RPCError, got %v", err)
	}

	// 5. Shutdown
	var shutRes ShutdownResult
	if err := hostConn.Call(ctx, MethodShutdown, ShutdownParams{}, &shutRes); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if !shutRes.OK {
		t.Fatalf("expected shutdown ok=true")
	}
	_ = hostToPluginW.Close()
	_ = pluginToHostW.Close()

	if err := <-srvDone; err != nil {
		t.Fatalf("server exit err: %v", err)
	}
	<-hostDone

	mu.Lock()
	defer mu.Unlock()
	if consentReq.PeerID != "dev-peer1" {
		t.Fatalf("consentReq = %+v", consentReq)
	}
	if len(notifications) != 1 || notifications[0].Title != "Hello" {
		t.Fatalf("notifications = %+v", notifications)
	}
	if len(progresses) != 1 || progresses[0].BytesDone != 50 {
		t.Fatalf("progresses = %+v", progresses)
	}
	handler.mu.Lock()
	if !handler.shutdownSeen || handler.lastContext.LocalVirtualIP != "10.240.0.2" {
		t.Fatalf("handler state mismatch: shutdown=%v ctx=%+v", handler.shutdownSeen, handler.lastContext)
	}
	handler.mu.Unlock()
}

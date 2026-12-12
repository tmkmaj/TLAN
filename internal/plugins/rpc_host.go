package plugins

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

const (
	StatusStopped  = "stopped"
	StatusStarting = "starting"
	StatusRunning  = "running"
	StatusCrashed  = "crashed"

	defaultInitTimeout     = 10 * time.Second
	defaultShutdownTimeout = 3 * time.Second
	stderrRingLimit        = 64
	stderrLineMaxBytes     = 1024
)

// RuntimeStatus captures the live runtime health of a plugin instance.
type RuntimeStatus struct {
	PluginID     string    `json:"plugin_id"`
	State        string    `json:"state"`
	PID          int       `json:"pid,omitempty"`
	TokenSource  string    `json:"token_source,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	StderrTail   []string  `json:"stderr_tail,omitempty"`
	RestartCount int       `json:"restart_count,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// HostCallbacks routes plugin-to-host JSON-RPC callbacks into the TLAN desktop host.
type HostCallbacks struct {
	OnConsent  func(ctx context.Context, pluginID string, req pluginsdk.ConsentRequest) (pluginsdk.ConsentResponse, error)
	OnNotify   func(pluginID string, params pluginsdk.NotifyParams)
	OnProgress func(pluginID string, params pluginsdk.ProgressParams)
	OnStatus   func(pluginID string, status RuntimeStatus)
}

// RPCHostOptions configures an out-of-process JSON-RPC 2.0 plugin host.
type RPCHostOptions struct {
	Manifest        core.PluginManifest
	ExePath         string
	Args            []string
	WorkDir         string
	PluginDir       string
	DataDir         string
	ExtraEnv        map[string]string
	HostVersion     string
	Callbacks       HostCallbacks
	InitTimeout     time.Duration
	ShutdownTimeout time.Duration
}

// RPCHost manages the lifecycle and stdio JSON-RPC 2.0 channel of one external plugin process.
type RPCHost struct {
	opts RPCHostOptions

	mu       sync.Mutex
	proc     *spawnedProcess
	conn     *pluginsdk.Conn
	serveCtx context.Context
	cancel   context.CancelFunc
	waitDone chan struct{}
	stopping atomic.Bool
	status   RuntimeStatus
	stderr   *stderrRing
}

// NewRPCHost creates a stopped RPCHost for an external plugin.
func NewRPCHost(opts RPCHostOptions) *RPCHost {
	if opts.InitTimeout <= 0 {
		opts.InitTimeout = defaultInitTimeout
	}
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = defaultShutdownTimeout
	}
	if opts.HostVersion == "" {
		opts.HostVersion = core.CurrentVersion
	}
	return &RPCHost{
		opts: opts,
		status: RuntimeStatus{
			PluginID:  opts.Manifest.ID,
			State:     StatusStopped,
			UpdatedAt: time.Now().UTC(),
		},
		stderr: newStderrRing(stderrRingLimit),
	}
}

// Start spawns the plugin binary, wires stderr logging and bidirectional RPC,
// and executes the plugin/initialize handshake.
func (h *RPCHost) Start(ctx context.Context, initParams pluginsdk.InitializeParams) (pluginsdk.InitializeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	h.mu.Lock()
	if h.proc != nil {
		h.mu.Unlock()
		return pluginsdk.InitializeResult{}, fmt.Errorf("plugin %q is already running", h.opts.Manifest.ID)
	}
	h.stopping.Store(false)
	h.stderr.Reset()
	h.setStatusLocked(StatusStarting, 0, "", "")
	h.mu.Unlock()

	env := make(map[string]string, len(h.opts.ExtraEnv)+3)
	for k, v := range h.opts.ExtraEnv {
		env[k] = v
	}
	env["TLAN_PLUGIN_ID"] = h.opts.Manifest.ID
	if h.opts.PluginDir != "" {
		env["TLAN_PLUGIN_DIR"] = h.opts.PluginDir
	}
	if h.opts.DataDir != "" {
		env["TLAN_PLUGIN_DATA_DIR"] = h.opts.DataDir
	}

	proc, err := spawnPluginProcess(spawnSpec{
		ExePath:  h.opts.ExePath,
		Args:     h.opts.Args,
		WorkDir:  h.opts.WorkDir,
		Sandbox:  h.opts.Manifest.Sandbox,
		ExtraEnv: env,
	})
	if err != nil {
		h.mu.Lock()
		h.setStatusLocked(StatusCrashed, 0, "", err.Error())
		h.mu.Unlock()
		return pluginsdk.InitializeResult{}, fmt.Errorf("spawn plugin %q: %w", h.opts.Manifest.ID, err)
	}

	serveCtx, cancel := context.WithCancel(context.Background())
	conn := pluginsdk.NewConn(proc.Stdout, proc.Stdin, h.dispatchPluginRequest)
	waitDone := make(chan struct{})

	h.mu.Lock()
	h.proc = proc
	h.conn = conn
	h.serveCtx = serveCtx
	h.cancel = cancel
	h.waitDone = waitDone
	h.mu.Unlock()

	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		h.drainStderr(proc.Stderr)
	}()

	go func() {
		_ = conn.Serve(serveCtx)
	}()

	go func() {
		defer close(waitDone)
		waitErr := proc.Wait()
		<-stderrDone
		_ = conn.Close()
		_ = proc.Close()

		h.mu.Lock()
		if h.proc == proc {
			h.proc = nil
			h.conn = nil
			h.cancel = nil
		}
		if h.stopping.Load() {
			h.setStatusLocked(StatusStopped, 0, proc.TokenSource, "")
		} else {
			errMsg := "process exited unexpectedly"
			if waitErr != nil {
				errMsg = waitErr.Error()
			}
			h.setStatusLocked(StatusCrashed, 0, proc.TokenSource, errMsg)
		}
		h.mu.Unlock()
	}()

	if initParams.APIVersion == 0 {
		initParams.APIVersion = pluginsdk.APIVersion
	}
	if initParams.HostVersion == "" {
		initParams.HostVersion = h.opts.HostVersion
	}
	if initParams.PluginDir == "" {
		initParams.PluginDir = h.opts.PluginDir
	}
	if initParams.DataDir == "" {
		initParams.DataDir = h.opts.DataDir
	}

	initCtx, initCancel := context.WithTimeout(ctx, h.opts.InitTimeout)
	defer initCancel()

	var initRes pluginsdk.InitializeResult
	if err := conn.Call(initCtx, pluginsdk.MethodInitialize, initParams, &initRes); err != nil {
		_ = h.Stop(context.Background())
		tail := h.StderrTail()
		if len(tail) > 0 {
			return pluginsdk.InitializeResult{}, fmt.Errorf("plugin %q initialize failed: %w (stderr: %s)", h.opts.Manifest.ID, err, strings.Join(tail, " | "))
		}
		return pluginsdk.InitializeResult{}, fmt.Errorf("plugin %q initialize failed: %w", h.opts.Manifest.ID, err)
	}
	if !initRes.OK {
		_ = h.Stop(context.Background())
		return pluginsdk.InitializeResult{}, fmt.Errorf("plugin %q rejected initialization", h.opts.Manifest.ID)
	}

	h.mu.Lock()
	h.setStatusLocked(StatusRunning, proc.PID, proc.TokenSource, "")
	h.mu.Unlock()
	return initRes, nil
}

// UpdateContext forwards mesh connection and peer directory updates to the plugin.
func (h *RPCHost) UpdateContext(ctx context.Context, params pluginsdk.ContextUpdateParams) error {
	conn, err := h.activeConn()
	if err != nil {
		return err
	}
	return conn.Call(ctx, pluginsdk.MethodContextUpdate, params, nil)
}

// InvokeAction triggers a plugin UI action with target peers and optional payload.
func (h *RPCHost) InvokeAction(ctx context.Context, params pluginsdk.InvokeActionParams) (pluginsdk.InvokeActionResult, error) {
	conn, err := h.activeConn()
	if err != nil {
		return pluginsdk.InvokeActionResult{}, err
	}
	var res pluginsdk.InvokeActionResult
	if err := conn.Call(ctx, pluginsdk.MethodInvokeAction, params, &res); err != nil {
		return pluginsdk.InvokeActionResult{}, err
	}
	return res, nil
}

// Stop gracefully requests plugin/shutdown, closes stdio, waits briefly, and
// terminates the Job Object if the child does not exit cleanly.
func (h *RPCHost) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	h.mu.Lock()
	proc := h.proc
	conn := h.conn
	cancel := h.cancel
	waitDone := h.waitDone
	if proc == nil {
		h.setStatusLocked(StatusStopped, 0, "", "")
		h.mu.Unlock()
		return nil
	}
	h.stopping.Store(true)
	h.mu.Unlock()

	if conn != nil {
		shutCtx, shutCancel := context.WithTimeout(ctx, h.opts.ShutdownTimeout)
		var shutRes pluginsdk.ShutdownResult
		_ = conn.Call(shutCtx, pluginsdk.MethodShutdown, pluginsdk.ShutdownParams{}, &shutRes)
		shutCancel()
		_ = conn.Close()
	}
	_ = proc.Stdin.Close()
	if cancel != nil {
		cancel()
	}

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-waitDone:
	case <-timer.C:
		_ = proc.Kill()
		_ = proc.Close()
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
		}
	}

	h.mu.Lock()
	h.setStatusLocked(StatusStopped, 0, proc.TokenSource, "")
	h.mu.Unlock()
	return nil
}

// Status returns a snapshot of the plugin host's runtime status.
func (h *RPCHost) Status() RuntimeStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.status
	st.StderrTail = h.stderr.Snapshot()
	return st
}

// StderrTail returns the bounded ring buffer of recent stderr lines from the plugin.
func (h *RPCHost) StderrTail() []string {
	return h.stderr.Snapshot()
}

// PID returns the active child PID, or 0 if stopped.
func (h *RPCHost) PID() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.proc == nil {
		return 0
	}
	return h.proc.PID
}

func (h *RPCHost) activeConn() (*pluginsdk.Conn, error) {
	h.mu.Lock()
	conn := h.conn
	h.mu.Unlock()
	if conn == nil {
		return nil, fmt.Errorf("plugin %q is not running", h.opts.Manifest.ID)
	}
	return conn, nil
}

func (h *RPCHost) dispatchPluginRequest(ctx context.Context, method string, params json.RawMessage) (any, error) {
	pluginID := h.opts.Manifest.ID
	switch method {
	case pluginsdk.MethodHostRequestConsent:
		var req pluginsdk.ConsentRequest
		if len(params) > 0 && string(params) != "null" {
			if err := json.Unmarshal(params, &req); err != nil {
				return nil, &pluginsdk.RPCError{Code: pluginsdk.CodeInvalidParams, Message: "invalid consent params: " + err.Error()}
			}
		}
		if h.opts.Callbacks.OnConsent == nil {
			return pluginsdk.ConsentResponse{Decision: pluginsdk.ConsentReject}, nil
		}
		return h.opts.Callbacks.OnConsent(ctx, pluginID, req)

	case pluginsdk.MethodHostNotify:
		var n pluginsdk.NotifyParams
		if len(params) > 0 && string(params) != "null" {
			if err := json.Unmarshal(params, &n); err != nil {
				return nil, &pluginsdk.RPCError{Code: pluginsdk.CodeInvalidParams, Message: "invalid notify params: " + err.Error()}
			}
		}
		if h.opts.Callbacks.OnNotify != nil {
			h.opts.Callbacks.OnNotify(pluginID, n)
		}
		return map[string]bool{"ok": true}, nil

	case pluginsdk.MethodHostProgress:
		var p pluginsdk.ProgressParams
		if len(params) > 0 && string(params) != "null" {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, &pluginsdk.RPCError{Code: pluginsdk.CodeInvalidParams, Message: "invalid progress params: " + err.Error()}
			}
		}
		if h.opts.Callbacks.OnProgress != nil {
			h.opts.Callbacks.OnProgress(pluginID, p)
		}
		return map[string]bool{"ok": true}, nil

	default:
		return nil, &pluginsdk.RPCError{Code: pluginsdk.CodeMethodNotFound, Message: "unknown host method: " + method}
	}
}

func (h *RPCHost) drainStderr(r io.Reader) {
	if r == nil {
		return
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if len(line) > stderrLineMaxBytes {
			line = line[:stderrLineMaxBytes] + "..."
		}
		h.stderr.Add(line)
	}
}

func (h *RPCHost) setStatusLocked(state string, pid int, tokenSource, lastErr string) {
	h.status.State = state
	h.status.PID = pid
	if tokenSource != "" {
		h.status.TokenSource = tokenSource
	}
	h.status.LastError = lastErr
	h.status.UpdatedAt = time.Now().UTC()
	snapshot := h.status
	snapshot.StderrTail = h.stderr.Snapshot()
	cb := h.opts.Callbacks.OnStatus
	if cb != nil {
		go cb(h.opts.Manifest.ID, snapshot)
	}
}

type stderrRing struct {
	mu    sync.Mutex
	limit int
	lines []string
}

func newStderrRing(limit int) *stderrRing {
	if limit <= 0 {
		limit = stderrRingLimit
	}
	return &stderrRing{limit: limit}
}

func (r *stderrRing) Add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lines) >= r.limit {
		copy(r.lines, r.lines[1:])
		r.lines[len(r.lines)-1] = line
		return
	}
	r.lines = append(r.lines, line)
}

func (r *stderrRing) Reset() {
	r.mu.Lock()
	r.lines = nil
	r.mu.Unlock()
}

func (r *stderrRing) Snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lines) == 0 {
		return nil
	}
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}

// WaitStopped blocks until the managed child exits or ctx is canceled.
func (h *RPCHost) WaitStopped(ctx context.Context) error {
	h.mu.Lock()
	waitDone := h.waitDone
	h.mu.Unlock()
	if waitDone == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-waitDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

var ErrPluginNotInstalled = errors.New("plugin is not installed")

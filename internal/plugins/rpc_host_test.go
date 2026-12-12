package plugins

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

// TestHelperPluginProcess is executed as a real child process by TestRPCHostSubprocessIntegration.
func TestHelperPluginProcess(t *testing.T) {
	if os.Getenv("TLAN_PLUGIN_HELPER") != "1" {
		return
	}
	mode := os.Getenv("TLAN_PLUGIN_HELPER_MODE")
	fmt.Fprintln(os.Stderr, "helper-plugin: booting")

	h := &helperPluginHandler{mode: mode}
	srv := pluginsdk.NewServer(h)
	if err := srv.ServeStdio(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "helper-plugin: serve error: %v\n", err)
		os.Exit(2)
	}
	os.Exit(0)
}

type helperPluginHandler struct {
	mode string
}

func (h *helperPluginHandler) Initialize(_ context.Context, _ *pluginsdk.HostClient, params pluginsdk.InitializeParams) (pluginsdk.InitializeResult, error) {
	fmt.Fprintf(os.Stderr, "helper-plugin: initialized host=%s vip=%s\n", params.HostVersion, params.VirtualIP)
	return pluginsdk.InitializeResult{
		OK:              true,
		ManifestVersion: "1.5.0",
		Capabilities:    []string{"ui.notify", "ui.consent"},
		ListenPorts:     []pluginsdk.PortSpec{{Proto: "tcp", Port: 19455, Name: "helper"}},
	}, nil
}

func (h *helperPluginHandler) ContextUpdate(_ context.Context, _ *pluginsdk.HostClient, params pluginsdk.ContextUpdateParams) error {
	fmt.Fprintf(os.Stderr, "helper-plugin: context peers=%d\n", len(params.Peers))
	return nil
}

func (h *helperPluginHandler) InvokeAction(ctx context.Context, host *pluginsdk.HostClient, params pluginsdk.InvokeActionParams) (pluginsdk.InvokeActionResult, error) {
	if params.ActionID == "crash_now" || h.mode == "crash_on_action" {
		fmt.Fprintln(os.Stderr, "helper-plugin: intentional crash")
		os.Exit(42)
	}
	_ = host.Notify(ctx, pluginsdk.NotifyParams{
		Level:   "info",
		Title:   "Subprocess Plugin",
		Message: "Action " + params.ActionID + " started",
	})
	_ = host.Progress(ctx, pluginsdk.ProgressParams{
		TaskID:     "task-sub-1",
		PeerID:     "dev-peer",
		Phase:      "streaming",
		BytesDone:  128,
		BytesTotal: 256,
		SpeedBPS:   1024,
	})
	consent, err := host.RequestConsent(ctx, pluginsdk.ConsentRequest{
		Title:    "Subprocess Consent",
		Message:  "Proceed with action?",
		PeerID:   "dev-peer",
		PeerName: "Bob",
	})
	if err != nil {
		return pluginsdk.InvokeActionResult{}, err
	}
	results := make(map[string]pluginsdk.ActionResult, len(params.TargetDeviceIDs))
	for _, id := range params.TargetDeviceIDs {
		results[id] = pluginsdk.ActionResult{
			OK:      consent.Decision == pluginsdk.ConsentAccept || consent.Decision == pluginsdk.ConsentAcceptTrust,
			Message: "decision=" + consent.Decision,
		}
	}
	return pluginsdk.InvokeActionResult{
		OK:      true,
		Message: "completed",
		Results: results,
	}, nil
}

func (h *helperPluginHandler) Shutdown(_ context.Context) error {
	fmt.Fprintln(os.Stderr, "helper-plugin: clean shutdown")
	return nil
}

func TestRPCHostSubprocessIntegration(t *testing.T) {
	for _, sandbox := range []string{core.PluginSandboxRestricted, core.PluginSandboxInteractive} {
		t.Run("sandbox_"+sandbox, func(t *testing.T) {
			var mu sync.Mutex
			var gotNotify []pluginsdk.NotifyParams
			var gotProgress []pluginsdk.ProgressParams
			var gotConsent pluginsdk.ConsentRequest

			manifest := core.PluginManifest{
				ID:         "helper-plugin",
				Name:       "Helper Plugin",
				Version:    "1.5.0",
				APIVersion: core.PluginAPIVersion,
				Runtime:    core.PluginRuntimeExternal,
				Entrypoint: "helper.exe",
				Sandbox:    sandbox,
			}

			host := NewRPCHost(RPCHostOptions{
				Manifest:    manifest,
				ExePath:     os.Args[0],
				Args:        []string{"-test.run=^TestHelperPluginProcess$"},
				WorkDir:     t.TempDir(),
				PluginDir:   t.TempDir(),
				DataDir:     t.TempDir(),
				HostVersion: "1.5.0",
				ExtraEnv: map[string]string{
					"TLAN_PLUGIN_HELPER": "1",
				},
				Callbacks: HostCallbacks{
					OnConsent: func(_ context.Context, pluginID string, req pluginsdk.ConsentRequest) (pluginsdk.ConsentResponse, error) {
						mu.Lock()
						gotConsent = req
						mu.Unlock()
						if pluginID != "helper-plugin" {
							t.Errorf("unexpected pluginID %q", pluginID)
						}
						return pluginsdk.ConsentResponse{Decision: pluginsdk.ConsentAcceptTrust}, nil
					},
					OnNotify: func(_ string, p pluginsdk.NotifyParams) {
						mu.Lock()
						gotNotify = append(gotNotify, p)
						mu.Unlock()
					},
					OnProgress: func(_ string, p pluginsdk.ProgressParams) {
						mu.Lock()
						gotProgress = append(gotProgress, p)
						mu.Unlock()
					},
				},
			})

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			initRes, err := host.Start(ctx, pluginsdk.InitializeParams{
				NetworkID: "net-1",
				DeviceID:  "dev-a",
				VirtualIP: "10.240.0.2",
			})
			if err != nil {
				t.Fatalf("Start(%s): %v", sandbox, err)
			}
			defer host.Stop(context.Background())

			if !initRes.OK || initRes.ManifestVersion != "1.5.0" || len(initRes.ListenPorts) != 1 {
				t.Fatalf("unexpected initRes: %+v", initRes)
			}
			st := host.Status()
			if st.State != StatusRunning || st.PID <= 0 {
				t.Fatalf("unexpected status: %+v", st)
			}
			if runtime.GOOS == "windows" {
				if sandbox == core.PluginSandboxInteractive && st.TokenSource != "normal" {
					t.Fatalf("interactive sandbox expected normal token source, got %q", st.TokenSource)
				}
				if sandbox == core.PluginSandboxRestricted && isCurrentProcessElevated() && st.TokenSource == "normal" {
					t.Fatalf("restricted sandbox while elevated should drop privileges via winproc, got token_source=%q", st.TokenSource)
				}
			}

			if err := host.UpdateContext(ctx, pluginsdk.ContextUpdateParams{
				Connected:      true,
				NetworkID:      "net-1",
				LocalDeviceID:  "dev-a",
				LocalVirtualIP: "10.240.0.2",
				Peers:          []pluginsdk.PeerInfo{{ID: "dev-peer", Name: "Bob", VirtualIP: "10.240.0.3", Online: true}},
			}); err != nil {
				t.Fatalf("UpdateContext: %v", err)
			}

			res, err := host.InvokeAction(ctx, pluginsdk.InvokeActionParams{
				ActionID:        "test_action",
				TargetDeviceIDs: []string{"dev-peer"},
				Payload:         json.RawMessage(`{"hello":"world"}`),
			})
			if err != nil {
				t.Fatalf("InvokeAction: %v", err)
			}
			if !res.OK || !res.Results["dev-peer"].OK || res.Results["dev-peer"].Message != "decision=accept_trust" {
				t.Fatalf("unexpected invoke result: %+v", res)
			}

			if err := host.Stop(ctx); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			if host.Status().State != StatusStopped {
				t.Fatalf("expected stopped state, got %+v", host.Status())
			}

			mu.Lock()
			if gotConsent.PeerID != "dev-peer" {
				t.Fatalf("consent callback not received: %+v", gotConsent)
			}
			if len(gotNotify) == 0 || gotNotify[0].Title != "Subprocess Plugin" {
				t.Fatalf("notify callback not received: %+v", gotNotify)
			}
			if len(gotProgress) == 0 || gotProgress[0].BytesDone != 128 {
				t.Fatalf("progress callback not received: %+v", gotProgress)
			}
			mu.Unlock()

			stderrJoined := strings.Join(host.StderrTail(), "\n")
			if !strings.Contains(stderrJoined, "helper-plugin: booting") || !strings.Contains(stderrJoined, "helper-plugin: clean shutdown") {
				t.Fatalf("expected stderr lines captured, got %q", stderrJoined)
			}
		})
	}
}

func TestRPCHostDetectsUnexpectedCrash(t *testing.T) {
	manifest := core.PluginManifest{
		ID:         "crash-plugin",
		Name:       "Crash Plugin",
		Version:    "1.5.0",
		APIVersion: core.PluginAPIVersion,
		Runtime:    core.PluginRuntimeExternal,
		Entrypoint: "crash.exe",
		Sandbox:    core.PluginSandboxInteractive,
	}
	host := NewRPCHost(RPCHostOptions{
		Manifest:  manifest,
		ExePath:   os.Args[0],
		Args:      []string{"-test.run=^TestHelperPluginProcess$"},
		WorkDir:   t.TempDir(),
		PluginDir: t.TempDir(),
		DataDir:   t.TempDir(),
		ExtraEnv: map[string]string{
			"TLAN_PLUGIN_HELPER": "1",
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if _, err := host.Start(ctx, pluginsdk.InitializeParams{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer host.Stop(context.Background())

	if _, err := host.InvokeAction(ctx, pluginsdk.InvokeActionParams{ActionID: "crash_now"}); err == nil {
		t.Fatal("expected error when child process crashes")
	}
	if err := host.WaitStopped(ctx); err != nil {
		t.Fatalf("WaitStopped: %v", err)
	}

	st := host.Status()
	if st.State != StatusCrashed {
		t.Fatalf("expected StatusCrashed, got %+v", st)
	}
	if !strings.Contains(strings.Join(st.StderrTail, "\n"), "intentional crash") {
		t.Fatalf("expected crash stderr tail, got %v", st.StderrTail)
	}
}

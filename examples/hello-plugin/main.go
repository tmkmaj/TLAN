// Command hello-plugin is a minimal out-of-process third-party TLAN plugin
// demonstrating the JSON-RPC 2.0 stdio SDK (pkg/pluginsdk).
//
// To sideload it locally into TLAN:
//  1. go build -mod=vendor -o hello-plugin.exe ./examples/hello-plugin
//  2. Copy hello-plugin.exe and examples/hello-plugin/manifest.json into
//     %APPDATA%\TLAN\plugins\hello-plugin\
//  3. Restart TLAN or click "Scan Local Plugins" in Plugin Center.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

type helloPlugin struct {
	mu      sync.RWMutex
	init    pluginsdk.InitializeParams
	context pluginsdk.ContextUpdateParams
}

func (p *helloPlugin) Initialize(_ context.Context, _ *pluginsdk.HostClient, params pluginsdk.InitializeParams) (pluginsdk.InitializeResult, error) {
	p.mu.Lock()
	p.init = params
	p.mu.Unlock()
	log.Printf("hello-plugin initialized: host=%s device=%s vip=%s dataDir=%s",
		params.HostVersion, params.DeviceID, params.VirtualIP, params.DataDir)
	return pluginsdk.InitializeResult{
		OK:              true,
		PluginVersion:   "1.0.0",
		SDKVersion:      pluginsdk.SDKVersion,
		ManifestVersion: "1.0.0",
		Capabilities:    []string{"ui.notify", "ui.consent"},
	}, nil
}

func (p *helloPlugin) ContextUpdate(_ context.Context, _ *pluginsdk.HostClient, params pluginsdk.ContextUpdateParams) error {
	p.mu.Lock()
	p.context = params
	p.mu.Unlock()
	log.Printf("hello-plugin context updated: connected=%v peers=%d vip=%s",
		params.Connected, len(params.Peers), params.LocalVirtualIP)
	return nil
}

func (p *helloPlugin) InvokeAction(ctx context.Context, host *pluginsdk.HostClient, params pluginsdk.InvokeActionParams) (pluginsdk.InvokeActionResult, error) {
	p.mu.RLock()
	peers := append([]pluginsdk.PeerInfo(nil), p.context.Peers...)
	localVIP := p.context.LocalVirtualIP
	p.mu.RUnlock()

	peerByID := make(map[string]pluginsdk.PeerInfo, len(peers))
	for _, peer := range peers {
		peerByID[peer.ID] = peer
	}

	var payload struct {
		AskConsent bool   `json:"ask_consent"`
		Greeting   string `json:"greeting"`
	}
	if len(params.Payload) > 0 {
		_ = json.Unmarshal(params.Payload, &payload)
	}
	if payload.Greeting == "" {
		payload.Greeting = "Hello from TLAN example plugin!"
	}

	if payload.AskConsent {
		resp, err := host.RequestConsent(ctx, pluginsdk.ConsentRequest{
			Title:      "Hello Plugin",
			Message:    payload.Greeting,
			TimeoutSec: 30,
		})
		if err != nil {
			return pluginsdk.InvokeActionResult{OK: false, Error: err.Error()}, nil
		}
		if resp.Decision == pluginsdk.ConsentReject {
			return pluginsdk.InvokeActionResult{OK: false, Message: "rejected by user"}, nil
		}
	}

	_ = host.Notify(ctx, pluginsdk.NotifyParams{
		Level:   "info",
		Title:   "Hello Plugin",
		Message: fmt.Sprintf("%s (local VIP: %s, targets: %d)", payload.Greeting, localVIP, len(params.TargetDeviceIDs)),
	})

	results := make(map[string]pluginsdk.ActionResult, len(params.TargetDeviceIDs))
	for _, targetID := range params.TargetDeviceIDs {
		name := targetID
		if peer, ok := peerByID[targetID]; ok && peer.Name != "" {
			name = peer.Name
		}
		results[targetID] = pluginsdk.ActionResult{
			OK:      true,
			Message: fmt.Sprintf("%s -> %s", payload.Greeting, name),
		}
	}
	return pluginsdk.InvokeActionResult{
		OK:      true,
		Message: payload.Greeting,
		Results: results,
	}, nil
}

func (p *helloPlugin) Shutdown(_ context.Context) error {
	log.Printf("hello-plugin shutting down")
	return nil
}

func main() {
	// Always log to stderr; stdout is reserved strictly for framed JSON-RPC 2.0.
	log.SetOutput(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := pluginsdk.NewServer(&helloPlugin{})
	if err := srv.ServeStdio(ctx); err != nil {
		log.Printf("hello-plugin stopped with error: %v", err)
		os.Exit(1)
	}
}

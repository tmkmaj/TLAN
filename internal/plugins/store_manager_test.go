package plugins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

type stubBuiltin struct {
	mu           sync.Mutex
	id           string
	enabled      bool
	enableCount  int
	disableCount int
	lastDataDir  string
	lastCtx      pluginsdk.ContextUpdateParams
}

func (s *stubBuiltin) ID() string { return s.id }

func (s *stubBuiltin) Enable(_ context.Context, dataDir string, runtimeCtx pluginsdk.ContextUpdateParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = true
	s.enableCount++
	s.lastDataDir = dataDir
	s.lastCtx = runtimeCtx
	return nil
}

func (s *stubBuiltin) Disable(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = false
	s.disableCount++
	return nil
}

func (s *stubBuiltin) UpdateContext(_ context.Context, runtimeCtx pluginsdk.ContextUpdateParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCtx = runtimeCtx
	return nil
}

func TestBuiltinFileTransferStartsUninstalledAndLifecycleWorks(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewManager(ManagerOptions{RootDir: root})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	ft := &stubBuiltin{id: core.PluginIDFileTransfer}
	mgr.RegisterBuiltin(ft)

	// Built-in file-transfer MUST start uninstalled until voluntarily installed.
	if mgr.IsInstalled(core.PluginIDFileTransfer) || mgr.IsEnabled(core.PluginIDFileTransfer) {
		t.Fatal("file-transfer must start uninstalled on a fresh store")
	}
	if ids := mgr.InstalledPluginIDs(); len(ids) != 0 {
		t.Fatalf("InstalledPluginIDs = %v, want empty", ids)
	}

	// Voluntary install enables the builtin and records state.json.
	manifest := core.BuiltinFileTransferManifest()
	if _, err := mgr.Install(context.Background(), manifest, nil, nil); err != nil {
		t.Fatalf("Install builtin: %v", err)
	}
	if !mgr.IsInstalled(core.PluginIDFileTransfer) || !mgr.IsEnabled(core.PluginIDFileTransfer) {
		t.Fatal("expected file-transfer installed and enabled")
	}
	if ids := mgr.InstalledPluginIDs(); !slices.Equal(ids, []string{core.PluginIDFileTransfer}) {
		t.Fatalf("InstalledPluginIDs = %v", ids)
	}
	ft.mu.Lock()
	if !ft.enabled || ft.enableCount != 1 {
		t.Fatalf("builtin state = enabled:%v count:%d", ft.enabled, ft.enableCount)
	}
	ft.mu.Unlock()

	// ContextUpdate reaches active builtin.
	if err := mgr.UpdateContext(context.Background(), pluginsdk.ContextUpdateParams{
		Connected:      true,
		NetworkID:      "net-1",
		LocalDeviceID:  "dev-a",
		LocalVirtualIP: "10.240.0.2",
	}); err != nil {
		t.Fatalf("UpdateContext: %v", err)
	}
	ft.mu.Lock()
	if ft.lastCtx.LocalVirtualIP != "10.240.0.2" {
		t.Fatalf("builtin lastCtx = %+v", ft.lastCtx)
	}
	ft.mu.Unlock()

	// Disable stops builtin and removes from InstalledPluginIDs.
	if err := mgr.SetEnabled(context.Background(), core.PluginIDFileTransfer, false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	if mgr.IsEnabled(core.PluginIDFileTransfer) || !mgr.IsInstalled(core.PluginIDFileTransfer) {
		t.Fatal("expected installed=true enabled=false")
	}
	if ids := mgr.InstalledPluginIDs(); len(ids) != 0 {
		t.Fatalf("InstalledPluginIDs after disable = %v, want empty", ids)
	}
	ft.mu.Lock()
	if ft.enabled {
		t.Fatal("builtin should be disabled")
	}
	ft.mu.Unlock()

	// Re-enable then Uninstall cleanly removes from state.json and reloads empty.
	if err := mgr.SetEnabled(context.Background(), core.PluginIDFileTransfer, true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	if err := mgr.Uninstall(context.Background(), core.PluginIDFileTransfer); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if mgr.IsInstalled(core.PluginIDFileTransfer) {
		t.Fatal("expected uninstalled after Uninstall")
	}
	ft.mu.Lock()
	if ft.enabled {
		t.Fatal("builtin should be disabled after uninstall")
	}
	ft.mu.Unlock()

	// Reload from disk verifies persistence.
	reloaded, err := NewManager(ManagerOptions{RootDir: root})
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	if reloaded.IsInstalled(core.PluginIDFileTransfer) {
		t.Fatal("uninstalled plugin reappeared after reload")
	}
}

func TestExternalDownloadSHA256VerificationAndPathTraversalRejection(t *testing.T) {
	payload := []byte("fake-external-plugin-binary-content-1234567890")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	var reportedPlugins []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == core.PluginDownloadPath("demo-ext"):
			w.Header().Set("X-Plugin-SHA256", sumHex)
			_, _ = w.Write(payload)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/plugins"):
			var body struct {
				InstalledPlugins []string `json:"installed_plugins"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			reportedPlugins = body.InstalledPlugins
			_ = json.NewEncoder(w).Encode(clientapi.Device{ID: "dev-a", InstalledPlugins: body.InstalledPlugins})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	apiClient := clientapi.New(ts.URL, "member_test_token")
	root := t.TempDir()
	mgr, err := NewManager(ManagerOptions{RootDir: root})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Entrypoint path traversal must be rejected.
	badEntry := core.PluginManifest{
		ID:          "demo-ext",
		Name:        "Demo Ext",
		Version:     "1.0.0",
		APIVersion:  core.PluginAPIVersion,
		Runtime:     core.PluginRuntimeExternal,
		Entrypoint:  "../evil.exe",
		DownloadURL: core.PluginDownloadPath("demo-ext"),
		SHA256:      sumHex,
	}
	if _, err := mgr.Install(context.Background(), badEntry, apiClient, nil); err == nil {
		t.Fatal("expected path traversal entrypoint rejection")
	}

	// 2. SHA-256 mismatch must fail closed and leave no partial binary behind.
	badHash := core.PluginManifest{
		ID:          "demo-ext",
		Name:        "Demo Ext",
		Version:     "1.0.0",
		APIVersion:  core.PluginAPIVersion,
		Runtime:     core.PluginRuntimeExternal,
		Entrypoint:  "bin/demo.exe",
		DownloadURL: core.PluginDownloadPath("demo-ext"),
		SHA256:      strings.Repeat("0", 64),
	}
	if _, err := mgr.Install(context.Background(), badHash, apiClient, nil); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	if mgr.IsInstalled("demo-ext") {
		t.Fatal("plugin should not be installed on SHA-256 mismatch")
	}

	// 3. Valid external download succeeds, verifies SHA-256, writes manifest.json, and syncs to server.
	goodManifest := badHash
	goodManifest.SHA256 = sumHex
	goodManifest.Size = int64(len(payload))
	var progressSeen int64
	rec, err := mgr.Install(context.Background(), goodManifest, apiClient, func(written, _ int64) {
		progressSeen = written
	})
	if err != nil {
		t.Fatalf("Install external: %v", err)
	}
	if progressSeen != int64(len(payload)) {
		t.Fatalf("progressSeen = %d, want %d", progressSeen, len(payload))
	}
	if rec.Manifest.ID != "demo-ext" || !rec.Enabled {
		t.Fatalf("unexpected record: %+v", rec)
	}
	binPath := filepath.Join(root, "demo-ext", "bin", "demo.exe")
	gotBytes, err := os.ReadFile(binPath)
	if err != nil || string(gotBytes) != string(payload) {
		t.Fatalf("committed binary mismatch: err=%v len=%d", err, len(gotBytes))
	}
	if _, err := os.Stat(filepath.Join(root, "demo-ext", "manifest.json")); err != nil {
		t.Fatalf("manifest.json missing: %v", err)
	}

	dev, err := mgr.SyncToServer(apiClient, core.NetworkID("net-1"), core.DeviceID("dev-a"))
	if err != nil {
		t.Fatalf("SyncToServer: %v", err)
	}
	if !slices.Equal(reportedPlugins, []string{"demo-ext"}) || !slices.Equal(dev.InstalledPlugins, []string{"demo-ext"}) {
		t.Fatalf("SyncToServer reported=%v dev=%v", reportedPlugins, dev.InstalledPlugins)
	}
}

func TestSideloadLocalPluginDiscovery(t *testing.T) {
	root := t.TempDir()
	pluginDir := filepath.Join(root, "remote-desk")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "remote-desk.exe"), []byte("dummy-exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := core.PluginManifest{
		ID:             "remote-desk",
		Name:           "Remote Desktop",
		NameZH:         "远程控制",
		Version:        "1.0.0",
		APIVersion:     core.PluginAPIVersion,
		Runtime:        core.PluginRuntimeExternal,
		Entrypoint:     "remote-desk.exe",
		Sandbox:        core.PluginSandboxInteractive,
		MutualRequired: true,
		UIActions: []core.PluginUIAction{{
			ID:            "remote_control",
			LabelZH:       "远程控制",
			LabelEN:       "Remote Control",
			Scope:         "peer_context",
			RequireOnline: true,
			RequireMutual: true,
		}},
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(ManagerOptions{RootDir: root})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	rec, ok := mgr.GetInstalled("remote-desk")
	if !ok || !rec.Sideloaded || !rec.Enabled {
		t.Fatalf("expected sideloaded remote-desk plugin, got ok=%v rec=%+v", ok, rec)
	}

	actions := mgr.UIActionsForPeer(clientapi.Device{
		ID:               "dev-peer",
		Online:           true,
		InstalledPlugins: []string{"remote-desk"},
	})
	if len(actions) != 1 || actions[0].Action.ID != "remote_control" || !actions[0].PeerHasPlugin {
		t.Fatalf("unexpected UIActionsForPeer: %+v", actions)
	}

	// Disabling sideloaded plugin must persist across re-scans.
	if err := mgr.SetEnabled(context.Background(), "remote-desk", false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	if _, err := mgr.ScanLocalPlugins(); err != nil {
		t.Fatalf("ScanLocalPlugins: %v", err)
	}
	if mgr.IsEnabled("remote-desk") {
		t.Fatal("disabled sideloaded plugin should remain disabled after rescan")
	}
}

func TestExampleHelloPluginManifestIsValid(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "hello-plugin", "manifest.json"))
	if err != nil {
		t.Fatalf("read example manifest: %v", err)
	}
	var m core.PluginManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode example manifest: %v", err)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("example hello-plugin manifest invalid: %v", err)
	}
}

func TestBuiltinManifestVersionSyncAndExternalPluginUpgrade(t *testing.T) {
	root := t.TempDir()
	store, err := NewStore(root)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	stale := core.BuiltinRemoteDesktopManifest()
	stale.Version = "1.0.0"
	stale.Repository = ""
	if err := store.SaveState(StoreState{
		Installed: map[string]InstalledPlugin{
			core.PluginIDRemoteDesktop: {
				Manifest: stale,
				Enabled:  false,
			},
		},
	}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	mgr, err := NewManager(ManagerOptions{RootDir: root})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	rec, ok := mgr.GetInstalled(core.PluginIDRemoteDesktop)
	if !ok {
		t.Fatal("expected remote-desktop installed after reload")
	}
	if rec.Enabled {
		t.Fatal("syncBuiltinManifests must preserve user Enabled=false")
	}
	if rec.Manifest.Version != core.PluginVersionRemoteDesktop {
		t.Fatalf("synced version = %q, want %q", rec.Manifest.Version, core.PluginVersionRemoteDesktop)
	}
	if rec.Manifest.Repository != core.PluginRepoRemoteDesktop {
		t.Fatalf("synced repository = %q, want %q", rec.Manifest.Repository, core.PluginRepoRemoteDesktop)
	}

	// Verify external plugin upgrade from v1.0.0 -> v1.1.0 is detected and applied cleanly.
	v1Bytes := []byte("ext-plugin-binary-v1.0.0")
	v2Bytes := []byte("ext-plugin-binary-v1.1.0-updated")
	v1Sum := sha256.Sum256(v1Bytes)
	v2Sum := sha256.Sum256(v2Bytes)
	v1Hex := hex.EncodeToString(v1Sum[:])
	v2Hex := hex.EncodeToString(v2Sum[:])

	currentPayload := v1Bytes
	currentHex := v1Hex
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == core.PluginDownloadPath("ver-ext") {
			w.Header().Set("X-Plugin-SHA256", currentHex)
			_, _ = w.Write(currentPayload)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	apiClient := clientapi.New(ts.URL, "member_test_token")
	m1 := core.PluginManifest{
		ID:          "ver-ext",
		Name:        "Versioned Plugin",
		Version:     "1.0.0",
		APIVersion:  core.PluginAPIVersion,
		Runtime:     core.PluginRuntimeExternal,
		Entrypoint:  "ver-ext.exe",
		DownloadURL: core.PluginDownloadPath("ver-ext"),
		SHA256:      v1Hex,
		Size:        int64(len(v1Bytes)),
	}
	if _, err := mgr.Install(context.Background(), m1, apiClient, nil); err != nil {
		t.Fatalf("Install v1: %v", err)
	}
	if got := mgr.InstalledVersion("ver-ext"); got != "1.0.0" {
		t.Fatalf("InstalledVersion = %q, want 1.0.0", got)
	}
	m2 := m1
	m2.Version = "1.1.0"
	m2.SHA256 = v2Hex
	m2.Size = int64(len(v2Bytes))
	if !mgr.HasUpdate("ver-ext", m2) {
		t.Fatal("expected HasUpdate to be true for 1.0.0 -> 1.1.0")
	}
	currentPayload = v2Bytes
	currentHex = v2Hex
	if _, err := mgr.Install(context.Background(), m2, apiClient, nil); err != nil {
		t.Fatalf("Upgrade to v2: %v", err)
	}
	if got := mgr.InstalledVersion("ver-ext"); got != "1.1.0" {
		t.Fatalf("InstalledVersion after upgrade = %q, want 1.1.0", got)
	}
	if mgr.HasUpdate("ver-ext", m2) {
		t.Fatal("expected HasUpdate to be false after upgrading to 1.1.0")
	}
}

package control_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/control"
	"github.com/private-radminlan/lanmesh/internal/storage"
)

func testWGKeypair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()), base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}

func newV150ControlFixture(t *testing.T) (*control.Server, *httptest.Server, *storage.Store, string, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	joinCode := "join-code-v150-secret"
	adminToken := "admin-token-v150-secret-123456"
	if _, err := store.EnsurePrivateNetwork("TLAN", joinCode, "10.240.0.0/24"); err != nil {
		t.Fatal(err)
	}
	svc := &control.Server{
		Store:                  store,
		AdminToken:             adminToken,
		StartedAt:              time.Now().UTC(),
		ServerVersion:          core.CurrentVersion,
		RequireMajorMinorMatch: true,
		PluginsDir:             filepath.Join(dir, "plugins"),
		ReleasesDir:            filepath.Join(dir, "releases"),
	}
	ts := httptest.NewServer(svc.Handler())
	t.Cleanup(ts.Close)
	return svc, ts, store, joinCode, adminToken
}

func TestOutdatedClient426CanDiscoverAndDownloadRelease(t *testing.T) {
	_, ts, _, joinCode, adminToken := newV150ControlFixture(t)

	// Outdated client before any release is uploaded: gets available:false (200 OK).
	outdated := clientapi.New(ts.URL, "")
	outdated.AgentVersion = "1.4.1"
	emptyResp, err := outdated.GetClientRelease(core.ReleasePlatformWindowsAMD64)
	if err != nil {
		t.Fatalf("GetClientRelease(empty) failed: %v", err)
	}
	if emptyResp.Available || emptyResp.ServerVersion != core.CurrentVersion {
		t.Fatalf("unexpected empty release response: %+v", emptyResp)
	}

	// Outdated client enroll attempt MUST fail with 426 / *VersionMismatchError.
	priv, pub := testWGKeypair(t)
	_, enrollErr := outdated.Enroll(joinCode, core.RegisterDeviceRequest{
		DeviceID:           "dev-old-1",
		WireGuardPublicKey: pub,
		DisplayName:        "OldClient",
	}, priv)
	var vmErr *clientapi.VersionMismatchError
	if !errors.As(enrollErr, &vmErr) {
		t.Fatalf("Enroll(1.4.1) error = %T (%v), want *VersionMismatchError", enrollErr, enrollErr)
	}
	if !strings.HasPrefix(vmErr.Error(), "version_mismatch:") {
		t.Fatalf("VersionMismatchError.Error() = %q", vmErr.Error())
	}
	if vmErr.ServerVersion != core.CurrentVersion || vmErr.ClientVersion != "1.4.1" {
		t.Fatalf("unexpected VersionMismatchError: %+v", vmErr)
	}

	// Admin uploads a new Windows client installer release via /api/v1/admin/client-release.
	adminClient := clientapi.NewAdmin(ts.URL, adminToken)
	installerBytes := []byte("MZ-fake-tlan-installer-v1.5.0-payload-" + strings.Repeat("X", 4096))
	expectedSum := sha256.Sum256(installerBytes)
	expectedSHA := hex.EncodeToString(expectedSum[:])

	uploaded, err := adminClient.UploadClientRelease(context.Background(), clientapi.UploadClientReleaseRequest{
		Version:  "1.5.0",
		Platform: core.ReleasePlatformWindowsAMD64,
		Kind:     core.ReleaseKindInstaller,
		Filename: "TLAN-Setup-1.5.0.exe",
		NotesZH:  "新增插件系统与自动更新",
		NotesEN:  "Added plugin system and auto-update",
		Body:     bytes.NewReader(installerBytes),
	})
	if err != nil {
		t.Fatalf("UploadClientRelease failed: %v", err)
	}
	if uploaded.SHA256 != expectedSHA || uploaded.Size != int64(len(installerBytes)) || uploaded.Filename != "TLAN-Setup-1.5.0.exe" {
		t.Fatalf("unexpected uploaded release: %+v", uploaded)
	}

	// Overview also reflects the hosted client release.
	overview, err := adminClient.Overview()
	if err != nil {
		t.Fatalf("Overview failed: %v", err)
	}
	if overview.ClientRelease == nil || overview.ClientRelease.Version != "1.5.0" || overview.ClientRelease.SHA256 != expectedSHA {
		t.Fatalf("Overview.ClientRelease = %+v", overview.ClientRelease)
	}

	// Outdated client (no auth token, AgentVersion=1.4.1) can check AND download the update!
	relResp, err := outdated.GetClientRelease(core.ReleasePlatformWindowsAMD64)
	if err != nil {
		t.Fatalf("GetClientRelease(outdated) failed: %v", err)
	}
	if !relResp.Available || relResp.Release == nil || relResp.Release.SHA256 != expectedSHA {
		t.Fatalf("unexpected release response: %+v", relResp)
	}
	var downloaded bytes.Buffer
	gotSHA, gotSize, err := outdated.DownloadClientRelease(context.Background(), core.ReleasePlatformWindowsAMD64, &downloaded, nil)
	if err != nil {
		t.Fatalf("DownloadClientRelease(outdated) failed: %v", err)
	}
	if gotSHA != expectedSHA || gotSize != int64(len(installerBytes)) || !bytes.Equal(downloaded.Bytes(), installerBytes) {
		t.Fatalf("downloaded release mismatch: sha=%s size=%d", gotSHA, gotSize)
	}

	// Admin deletes release -> subsequent client check returns Available: false.
	if err := adminClient.DeleteClientRelease(core.ReleasePlatformWindowsAMD64); err != nil {
		t.Fatalf("DeleteClientRelease failed: %v", err)
	}
	afterDelete, err := outdated.GetClientRelease(core.ReleasePlatformWindowsAMD64)
	if err != nil {
		t.Fatalf("GetClientRelease after delete failed: %v", err)
	}
	if afterDelete.Available {
		t.Fatalf("expected Available=false after delete, got %+v", afterDelete)
	}
}

func TestSeedClientReleasesFromDisk(t *testing.T) {
	svc, ts, _, _, _ := newV150ControlFixture(t)

	platformDir := filepath.Join(svc.ReleasesDir, core.ReleasePlatformWindowsAMD64)
	if err := os.MkdirAll(platformDir, 0o750); err != nil {
		t.Fatal(err)
	}
	binary := []byte("seeded-tlan-setup-v1.5.0-beta-2")
	sum := sha256.Sum256(binary)
	wantSHA := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(platformDir, "TLAN-Setup-v1.5.0-beta-2-windows-amd64.exe"), binary, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := svc.SeedClientReleasesFromDisk(); err != nil {
		t.Fatalf("SeedClientReleasesFromDisk failed: %v", err)
	}

	client := clientapi.New(ts.URL, "")
	client.AgentVersion = "1.4.1"
	resp, err := client.GetClientRelease(core.ReleasePlatformWindowsAMD64)
	if err != nil {
		t.Fatalf("GetClientRelease failed: %v", err)
	}
	if !resp.Available || resp.Release == nil || resp.Release.Kind != core.ReleaseKindInstaller || resp.Release.Version != "1.5.0-beta-2" || resp.Release.SHA256 != wantSHA {
		t.Fatalf("unexpected seeded release: %+v", resp)
	}
}

func TestPluginCatalogUploadDownloadHideMenuAndDeviceAdvertisement(t *testing.T) {
	_, ts, _, joinCode, adminToken := newV150ControlFixture(t)
	adminClient := clientapi.NewAdmin(ts.URL, adminToken)

	// 1. Default catalog contains built-in file-transfer and remote-desktop and refuses deletion.
	initialCat, err := adminClient.GetPlugins()
	if err != nil {
		t.Fatalf("admin GetPlugins failed: %v", err)
	}
	if len(initialCat.Catalog) != 2 ||
		initialCat.Catalog[0].ID != core.PluginIDFileTransfer || !initialCat.Catalog[0].Builtin ||
		initialCat.Catalog[1].ID != core.PluginIDRemoteDesktop || !initialCat.Catalog[1].Builtin {
		t.Fatalf("initial catalog = %+v", initialCat.Catalog)
	}
	if err := adminClient.DeletePlugin(core.PluginIDFileTransfer); err == nil {
		t.Fatal("expected deleting built-in file-transfer plugin to fail")
	}
	if err := adminClient.DeletePlugin(core.PluginIDRemoteDesktop); err == nil {
		t.Fatal("expected deleting built-in remote-desktop plugin to fail")
	}

	// 2. HidePluginMenu=true works when DefaultPlugins is empty.
	savedCfg, err := adminClient.SetChannelPluginConfig(core.ChannelPluginConfig{HidePluginMenu: true})
	if err != nil {
		t.Fatalf("SetChannelPluginConfig(hide=true) failed: %v", err)
	}
	if !savedCfg.HidePluginMenu || len(savedCfg.DefaultPlugins) != 0 {
		t.Fatalf("savedCfg = %+v, want HidePluginMenu=true", savedCfg)
	}

	// 3. Enroll two v1.5.0 members and verify channel_plugins arrives in Enroll & Session.
	privA, pubA := testWGKeypair(t)
	privB, pubB := testWGKeypair(t)
	enrollClient := clientapi.New(ts.URL, "")
	enrollClient.AgentVersion = "1.5.0"

	memA, err := enrollClient.Enroll(joinCode, core.RegisterDeviceRequest{
		DeviceID: "dev-alice", WireGuardPublicKey: pubA, DisplayName: "Alice",
	}, privA)
	if err != nil {
		t.Fatalf("Enroll Alice failed: %v", err)
	}
	if !memA.ChannelPlugins.HidePluginMenu || len(memA.ChannelPlugins.DefaultPlugins) != 0 {
		t.Fatalf("Enroll ChannelPlugins = %+v, want HidePluginMenu=true", memA.ChannelPlugins)
	}
	memB, err := enrollClient.Enroll(joinCode, core.RegisterDeviceRequest{
		DeviceID: "dev-bob", WireGuardPublicKey: pubB, DisplayName: "Bob",
	}, privB)
	if err != nil {
		t.Fatalf("Enroll Bob failed: %v", err)
	}

	clientA := clientapi.New(ts.URL, memA.Token)
	clientA.AgentVersion = "1.5.0"

	// 4. Upload a custom external plugin via multipart -> SHA-256 computed server-side.
	pluginBin := []byte("ELF-or-PE-custom-plugin-bytes-v1.5.0")
	pluginSum := sha256.Sum256(pluginBin)
	pluginSHA := hex.EncodeToString(pluginSum[:])
	uploaded, err := adminClient.RegisterPluginMultipart(context.Background(), core.PluginManifest{
		ID:             "screen-share",
		Name:           "Screen Share",
		NameZH:         "屏幕共享",
		Version:        "1.5.0",
		APIVersion:     core.PluginAPIVersion,
		Runtime:        core.PluginRuntimeExternal,
		Entrypoint:     "share-plugin.exe",
		Sandbox:        core.PluginSandboxInteractive,
		MutualRequired: true,
	}, "share-plugin.exe", bytes.NewReader(pluginBin))
	if err != nil {
		t.Fatalf("RegisterPluginMultipart failed: %v", err)
	}
	if uploaded.SHA256 != pluginSHA || uploaded.Size != int64(len(pluginBin)) || uploaded.DownloadURL != core.PluginDownloadPath("screen-share") {
		t.Fatalf("unexpected uploaded plugin manifest: %+v", uploaded)
	}

	// Register another plugin via external HTTPS URL + SHA-256; reject plaintext http://.
	if _, err := adminClient.RegisterPluginManifest(core.PluginManifest{
		ID:          "bad-http",
		Name:        "Bad HTTP",
		Version:     "1.5.0",
		APIVersion:  1,
		Runtime:     core.PluginRuntimeExternal,
		Entrypoint:  "bad.exe",
		DownloadURL: "http://example.com/bad.exe",
		SHA256:      pluginSHA,
	}); err == nil {
		t.Fatal("expected plaintext http download_url to be rejected")
	}
	extURLPlugin, err := adminClient.RegisterPluginManifest(core.PluginManifest{
		ID:          "lan-chat",
		Name:        "LAN Chat",
		Version:     "1.5.0",
		APIVersion:  1,
		Runtime:     core.PluginRuntimeExternal,
		Entrypoint:  "chat.exe",
		DownloadURL: "https://plugins.example.com/lan-chat.exe",
		SHA256:      pluginSHA,
	})
	if err != nil || extURLPlugin.DownloadURL != "https://plugins.example.com/lan-chat.exe" {
		t.Fatalf("RegisterPluginManifest(HTTPS) = (%+v, %v)", extURLPlugin, err)
	}

	// 5. Adding default plugins automatically enforces HidePluginMenu = false.
	savedCfg, err = adminClient.SetChannelPluginConfig(core.ChannelPluginConfig{
		DefaultPlugins: []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop, "screen-share"},
		HidePluginMenu: true,
	})
	if err != nil {
		t.Fatalf("SetChannelPluginConfig(defaults) failed: %v", err)
	}
	if savedCfg.HidePluginMenu {
		t.Fatal("expected HidePluginMenu=false when DefaultPlugins is non-empty")
	}
	if !slices.Equal(savedCfg.DefaultPlugins, []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop, "screen-share"}) {
		t.Fatalf("DefaultPlugins = %v", savedCfg.DefaultPlugins)
	}

	// Verify Session & GetPlugins & AdminOverview reflect the updated config.
	sessA, err := clientA.Session()
	if err != nil {
		t.Fatalf("Session failed: %v", err)
	}
	if sessA.ChannelPlugins.HidePluginMenu || !slices.Equal(sessA.ChannelPlugins.DefaultPlugins, savedCfg.DefaultPlugins) {
		t.Fatalf("Session ChannelPlugins = %+v", sessA.ChannelPlugins)
	}
	memberCat, err := clientA.GetPlugins()
	if err != nil {
		t.Fatalf("member GetPlugins failed: %v", err)
	}
	if len(memberCat.Catalog) != 4 {
		t.Fatalf("expected 4 plugins in catalog, got %d", len(memberCat.Catalog))
	}

	// 6. Member downloads uploaded plugin from server and verifies SHA-256.
	var dlBuf bytes.Buffer
	gotSHA, gotSize, err := clientA.DownloadPlugin(context.Background(), "screen-share", &dlBuf, nil)
	if err != nil {
		t.Fatalf("DownloadPlugin failed: %v", err)
	}
	if gotSHA != pluginSHA || gotSize != int64(len(pluginBin)) || !bytes.Equal(dlBuf.Bytes(), pluginBin) {
		t.Fatalf("downloaded plugin mismatch: sha=%s size=%d", gotSHA, gotSize)
	}

	// Built-in plugins have no binary download endpoint (returns 404).
	if _, _, err := clientA.DownloadPlugin(context.Background(), core.PluginIDFileTransfer, &dlBuf, nil); err == nil {
		t.Fatal("expected builtin file-transfer download to return 404")
	}
	if _, _, err := clientA.DownloadPlugin(context.Background(), core.PluginIDRemoteDesktop, &dlBuf, nil); err == nil {
		t.Fatal("expected builtin remote-desktop download to return 404")
	}

	// 7. Device advertises InstalledPlugins (self allowed, other member forbidden).
	updatedSelf, err := clientA.SetInstalledPlugins(core.NetworkID(memA.Network.ID), core.DeviceID(memA.Member.ID), []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop})
	if err != nil {
		t.Fatalf("SetInstalledPlugins(self) failed: %v", err)
	}
	if !slices.Equal(updatedSelf.InstalledPlugins, []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop}) {
		t.Fatalf("updatedSelf.InstalledPlugins = %v", updatedSelf.InstalledPlugins)
	}
	if _, err := clientA.SetInstalledPlugins(core.NetworkID(memA.Network.ID), core.DeviceID(memB.Member.ID), []string{core.PluginIDFileTransfer}); err == nil {
		t.Fatal("expected member A modifying member B's installed plugins to be rejected")
	}

	// Verify ListDevices and AdminMembers include InstalledPlugins.
	devices, err := clientA.ListDevices(core.NetworkID(memA.Network.ID))
	if err != nil {
		t.Fatalf("ListDevices failed: %v", err)
	}
	foundAlice := false
	for _, d := range devices {
		if d.ID == "dev-alice" {
			foundAlice = true
			if !slices.Equal(d.InstalledPlugins, []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop}) {
				t.Fatalf("ListDevices Alice InstalledPlugins = %v", d.InstalledPlugins)
			}
		}
	}
	if !foundAlice {
		t.Fatal("Alice not found in ListDevices")
	}
	adminMembers, err := adminClient.Members()
	if err != nil {
		t.Fatalf("admin Members failed: %v", err)
	}
	foundAdminAlice := false
	for _, m := range adminMembers.Members {
		if m.ID == "dev-alice" {
			foundAdminAlice = true
			if !slices.Equal(m.InstalledPlugins, []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop}) {
				t.Fatalf("AdminMembers Alice InstalledPlugins = %v", m.InstalledPlugins)
			}
		}
	}
	if !foundAdminAlice {
		t.Fatal("Alice not found in AdminMembers")
	}

	// 8. Deleting custom plugin removes it from catalog and DefaultPlugins.
	if err := adminClient.DeletePlugin("screen-share"); err != nil {
		t.Fatalf("DeletePlugin(screen-share) failed: %v", err)
	}
	afterDelCat, err := adminClient.GetPlugins()
	if err != nil {
		t.Fatalf("GetPlugins after delete failed: %v", err)
	}
	if len(afterDelCat.Catalog) != 3 {
		t.Fatalf("expected 3 plugins after delete, got %d", len(afterDelCat.Catalog))
	}
	if !slices.Equal(afterDelCat.ChannelConfig.DefaultPlugins, []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop}) {
		t.Fatalf("expected screen-share pruned from DefaultPlugins, got %v", afterDelCat.ChannelConfig.DefaultPlugins)
	}
}

func TestWebAdminConsolePluginAndReleaseRoutesRequireCSRF(t *testing.T) {
	svc, _, _, _, adminToken := newV150ControlFixture(t)
	adminTS := httptest.NewServer(svc.AdminHandler(adminToken, false))
	defer adminTS.Close()

	// Unauthenticated request to /admin/api/plugins must return 401.
	resp, err := http.Get(adminTS.URL + "/admin/api/plugins")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /admin/api/plugins status = %d, want 401", resp.StatusCode)
	}

	// Login to admin console and test GET + POST with CSRF.
	loginBody, _ := json.Marshal(map[string]string{"token": adminToken})
	loginResp, err := http.Post(adminTS.URL+"/admin/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	defer loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login status = %d", loginResp.StatusCode)
	}
	var loginPayload struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginPayload)
	cookies := loginResp.Cookies()

	// POST without CSRF token must be rejected with 401.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, adminTS.URL+"/admin/api/plugins/config", strings.NewReader(`{"hide_plugin_menu":true}`))
	noCSRFReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		noCSRFReq.AddCookie(c)
	}
	noCSRFResp, err := http.DefaultClient.Do(noCSRFReq)
	if err != nil {
		t.Fatal(err)
	}
	noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /admin/api/plugins/config without CSRF status = %d, want 401", noCSRFResp.StatusCode)
	}

	// POST with CSRF token succeeds.
	csrfReq, _ := http.NewRequest(http.MethodPost, adminTS.URL+"/admin/api/plugins/config", strings.NewReader(`{"hide_plugin_menu":true}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.Header.Set("X-CSRF-Token", loginPayload.CSRF)
	for _, c := range cookies {
		csrfReq.AddCookie(c)
	}
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatal(err)
	}
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /admin/api/plugins/config with CSRF status = %d, want 200", csrfResp.StatusCode)
	}
}

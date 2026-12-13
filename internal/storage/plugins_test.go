package storage

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
)

func TestStorePluginCatalogAndChannelConfigHideMenuRule(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}

	// Built-in file-transfer and remote-desktop are always synthesized in the catalog.
	catalog := store.PluginCatalog()
	if len(catalog) != 2 || catalog[0].ID != core.PluginIDFileTransfer || !catalog[0].Builtin ||
		catalog[1].ID != core.PluginIDRemoteDesktop || !catalog[1].Builtin {
		t.Fatalf("initial catalog = %+v, want builtin file-transfer and remote-desktop", catalog)
	}
	if _, err := store.DeletePlugin(core.PluginIDFileTransfer); !errors.Is(err, ErrBuiltinPlugin) {
		t.Fatalf("DeletePlugin(file-transfer) = %v, want ErrBuiltinPlugin", err)
	}
	if _, err := store.DeletePlugin(core.PluginIDRemoteDesktop); !errors.Is(err, ErrBuiltinPlugin) {
		t.Fatalf("DeletePlugin(remote-desktop) = %v, want ErrBuiltinPlugin", err)
	}

	// HidePluginMenu allowed when DefaultPlugins is empty.
	cfg, err := store.SetChannelPluginConfig(core.ChannelPluginConfig{HidePluginMenu: true})
	if err != nil {
		t.Fatalf("SetChannelPluginConfig(hide=true, empty) = %v", err)
	}
	if !cfg.HidePluginMenu || len(cfg.DefaultPlugins) != 0 {
		t.Fatalf("got %+v, want HidePluginMenu=true", cfg)
	}

	// Non-empty DefaultPlugins forces HidePluginMenu = false.
	cfg, err = store.SetChannelPluginConfig(core.ChannelPluginConfig{
		DefaultPlugins: []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop},
		HidePluginMenu: true,
	})
	if err != nil {
		t.Fatalf("SetChannelPluginConfig(default=builtins) = %v", err)
	}
	if cfg.HidePluginMenu || !slices.Equal(cfg.DefaultPlugins, []string{core.PluginIDFileTransfer, core.PluginIDRemoteDesktop}) {
		t.Fatalf("expected HidePluginMenu=false with builtin defaults, got %+v", cfg)
	}

	// Unknown plugin ID in DefaultPlugins is rejected.
	if _, err := store.SetChannelPluginConfig(core.ChannelPluginConfig{DefaultPlugins: []string{"nonexistent-plugin"}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetChannelPluginConfig(unknown) = %v, want ErrNotFound", err)
	}

	// Upsert custom plugin, add to defaults, then delete custom plugin -> auto-removed from defaults.
	ext := core.PluginManifest{
		ID:          "screen-share",
		Name:        "Screen Share",
		Version:     "1.5.0",
		APIVersion:  core.PluginAPIVersion,
		Runtime:     core.PluginRuntimeExternal,
		Entrypoint:  "share.exe",
		DownloadURL: core.PluginDownloadPath("screen-share"),
		SHA256:      strings.Repeat("c", 64),
		Size:        12345,
	}
	if _, err := store.UpsertPlugin(ext); err != nil {
		t.Fatalf("UpsertPlugin = %v", err)
	}
	if _, err := store.SetChannelPluginConfig(core.ChannelPluginConfig{
		DefaultPlugins: []string{"screen-share", core.PluginIDFileTransfer},
	}); err != nil {
		t.Fatalf("SetChannelPluginConfig with custom plugin = %v", err)
	}
	deleted, err := store.DeletePlugin("screen-share")
	if err != nil || deleted.ID != "screen-share" {
		t.Fatalf("DeletePlugin = (%+v, %v)", deleted, err)
	}
	afterCfg := store.ChannelPluginConfig()
	if !slices.Equal(afterCfg.DefaultPlugins, []string{core.PluginIDFileTransfer}) {
		t.Fatalf("expected deleted plugin removed from defaults, got %+v", afterCfg)
	}

	// Reload from disk and verify persistence + read normalization.
	reloaded, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.ChannelPluginConfig(); !slices.Equal(got.DefaultPlugins, []string{core.PluginIDFileTransfer}) || got.HidePluginMenu {
		t.Fatalf("reloaded ChannelPluginConfig = %+v", got)
	}
}

func TestStoreDeviceInstalledPluginsDeepCloneAndNoOpPersist(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	netSummary, err := store.CreateNetwork("Lab", "secret-pass", "10.240.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := store.JoinNetwork(netSummary.ID, "Alice", "", "secret-pass")
	if err != nil {
		t.Fatal(err)
	}

	updated, err := store.SetDeviceInstalledPlugins(netSummary.ID, dev.ID, []string{"file-transfer", "alpha-tool", "file-transfer"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(updated.InstalledPlugins, []string{"alpha-tool", "file-transfer"}) {
		t.Fatalf("InstalledPlugins = %v", updated.InstalledPlugins)
	}
	// Mutating caller's returned slice must not corrupt store state.
	updated.InstalledPlugins[0] = "corrupted"
	listed, err := store.ListDevices(netSummary.ID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListDevices = (%+v, %v)", listed, err)
	}
	if !slices.Equal(listed[0].InstalledPlugins, []string{"alpha-tool", "file-transfer"}) {
		t.Fatalf("store snapshot was mutated via caller slice: %v", listed[0].InstalledPlugins)
	}
}

func TestStoreClientReleasesPersistence(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	rel := core.ClientRelease{
		Version:     "1.5.0",
		Platform:    core.ReleasePlatformWindowsAMD64,
		Kind:        core.ReleaseKindInstaller,
		Filename:    "TLAN-Setup-1.5.0.exe",
		Size:        2048,
		SHA256:      strings.Repeat("d", 64),
		NotesZH:     "新增插件系统与自动更新",
		NotesEN:     "Added plugin system and auto-update",
		PublishedAt: time.Now().UTC().Truncate(time.Second),
	}
	if _, err := store.SetClientRelease(rel); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Open(storePath)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.ClientRelease(core.ReleasePlatformWindowsAMD64)
	if !ok || got.Version != rel.Version || got.SHA256 != rel.SHA256 {
		t.Fatalf("reloaded ClientRelease = (%+v, %v)", got, ok)
	}
	if _, err := reloaded.DeleteClientRelease(core.ReleasePlatformWindowsAMD64); err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.ClientRelease(core.ReleasePlatformWindowsAMD64); ok {
		t.Fatal("expected deleted release to be absent")
	}
}

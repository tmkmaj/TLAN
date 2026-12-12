package core

import (
	"slices"
	"strings"
	"testing"
)

func TestBuiltinFileTransferManifestValid(t *testing.T) {
	m := BuiltinFileTransferManifest()
	if err := m.Validate(); err != nil {
		t.Fatalf("BuiltinFileTransferManifest().Validate() = %v", err)
	}
	if m.ID != PluginIDFileTransfer || m.Runtime != PluginRuntimeBuiltin || !m.MutualRequired || !m.Builtin {
		t.Fatalf("unexpected builtin manifest: %+v", m)
	}
	if m.Version != PluginVersionFileTransfer {
		t.Fatalf("version = %q, want %q", m.Version, PluginVersionFileTransfer)
	}
	if m.Repository != PluginRepoFileTransfer {
		t.Fatalf("repository = %q, want %q", m.Repository, PluginRepoFileTransfer)
	}
	if m.MinClientVersion == "" {
		t.Fatal("expected min_client_version on built-in file-transfer manifest")
	}
	if len(m.Ports) != 1 || m.Ports[0].Proto != "tcp" || m.Ports[0].Port != 19420 || m.Ports[0].Name != "transfer" {
		t.Fatalf("unexpected ports: %+v", m.Ports)
	}
}

func TestBuiltinRemoteDesktopManifestValid(t *testing.T) {
	m := BuiltinRemoteDesktopManifest()
	if err := m.Validate(); err != nil {
		t.Fatalf("BuiltinRemoteDesktopManifest().Validate() = %v", err)
	}
	if m.ID != PluginIDRemoteDesktop || m.Runtime != PluginRuntimeBuiltin || !m.MutualRequired || !m.Builtin {
		t.Fatalf("unexpected remote-desktop builtin manifest: %+v", m)
	}
	if m.Version != PluginVersionRemoteDesktop {
		t.Fatalf("version = %q, want %q", m.Version, PluginVersionRemoteDesktop)
	}
	if m.Repository != PluginRepoRemoteDesktop {
		t.Fatalf("repository = %q, want %q", m.Repository, PluginRepoRemoteDesktop)
	}
	if m.Sandbox != PluginSandboxInteractive {
		t.Fatalf("sandbox = %q, want %q", m.Sandbox, PluginSandboxInteractive)
	}
	if len(m.Ports) != 2 || m.Ports[0].Proto != "tcp" || m.Ports[0].Port != 19430 || m.Ports[1].Proto != "udp" || m.Ports[1].Port != 19431 {
		t.Fatalf("unexpected ports: %+v", m.Ports)
	}
	if !IsBuiltinPluginID(PluginIDFileTransfer) || !IsBuiltinPluginID(PluginIDRemoteDesktop) || IsBuiltinPluginID("custom-tool") {
		t.Fatalf("unexpected IsBuiltinPluginID results")
	}
	if all := BuiltinPluginManifests(); len(all) != 2 {
		t.Fatalf("len(BuiltinPluginManifests()) = %d, want 2", len(all))
	}
}

func TestChannelPluginConfigHideMenuRule(t *testing.T) {
	cfg, err := (ChannelPluginConfig{HidePluginMenu: true}).Normalized()
	if err != nil {
		t.Fatalf("empty defaults with hide_plugin_menu=true failed: %v", err)
	}
	if !cfg.HidePluginMenu || len(cfg.DefaultPlugins) != 0 {
		t.Fatalf("expected hide_plugin_menu=true with empty defaults, got %+v", cfg)
	}

	cfg, err = (ChannelPluginConfig{
		DefaultPlugins: []string{"file-transfer", "alpha-plugin", "file-transfer"},
		HidePluginMenu: true,
	}).Normalized()
	if err != nil {
		t.Fatalf("non-empty defaults failed: %v", err)
	}
	if cfg.HidePluginMenu {
		t.Fatal("expected HidePluginMenu to be forced false when DefaultPlugins is non-empty")
	}
	if !slices.Equal(cfg.DefaultPlugins, []string{"alpha-plugin", "file-transfer"}) {
		t.Fatalf("DefaultPlugins = %v, want [alpha-plugin file-transfer]", cfg.DefaultPlugins)
	}

	if _, err := (ChannelPluginConfig{DefaultPlugins: []string{"INVALID_ID"}}).Normalized(); err == nil {
		t.Fatal("expected invalid plugin ID to be rejected")
	}
}

func TestPluginManifestValidation(t *testing.T) {
	sha := strings.Repeat("a", 64)
	ext := PluginManifest{
		ID:          "custom-rdp",
		Name:        "Custom RDP",
		Version:     "1.5.0",
		APIVersion:  PluginAPIVersion,
		Runtime:     PluginRuntimeExternal,
		Entrypoint:  "bin/rdp.exe",
		Sandbox:     PluginSandboxInteractive,
		Platform:    ReleasePlatformWindowsAMD64,
		DownloadURL: "https://downloads.example.com/rdp.exe",
		SHA256:      sha,
	}
	if err := ext.ValidateExternalDownload(); err != nil {
		t.Fatalf("expected valid external manifest, got %v", err)
	}

	// Path traversal in entrypoint must be rejected.
	badEntry := ext
	badEntry.Entrypoint = "../evil.exe"
	if err := badEntry.Validate(); err == nil {
		t.Fatal("expected path traversal entrypoint to fail")
	}

	// Non-HTTPS external download URL must be rejected.
	badURL := ext
	badURL.DownloadURL = "http://downloads.example.com/rdp.exe"
	if err := badURL.Validate(); err == nil {
		t.Fatal("expected plaintext http download_url to fail")
	}

	// Server-relative download URL for own ID is allowed.
	relURL := ext
	relURL.DownloadURL = PluginDownloadPath(ext.ID)
	if err := relURL.ValidateExternalDownload(); err != nil {
		t.Fatalf("expected server-relative download_url to pass, got %v", err)
	}

	// Repository URL validation and version helpers.
	badRepo := ext
	badRepo.Repository = "http://github.com/tmkmaj/insecure"
	if err := badRepo.Validate(); err == nil {
		t.Fatal("expected non-https repository to fail")
	}
	goodRepo := ext
	goodRepo.Repository = "https://github.com/tmkmaj/custom-rdp"
	goodRepo.MinClientVersion = "1.5.0"
	if err := goodRepo.Validate(); err != nil {
		t.Fatalf("expected valid repository & min_client_version, got %v", err)
	}
	if !IsPluginUpdateAvailable("1.0.0", "1.1.0") || IsPluginUpdateAvailable("1.1.0", "1.1.0") || IsPluginUpdateAvailable("1.2.0", "1.1.0") {
		t.Fatal("unexpected IsPluginUpdateAvailable results")
	}
	if FormatPluginVersion("1.1.0") != "v1.1.0" || FormatPluginVersion("v1.1.0") != "v1.1.0" {
		t.Fatalf("unexpected FormatPluginVersion output")
	}
}

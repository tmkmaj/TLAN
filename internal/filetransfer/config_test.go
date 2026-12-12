package filetransfer

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestConfigPersistenceAndAutoAcceptPolicy(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "file-transfer", "config.json")

	// Missing config loads defaults.
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig missing: %v", err)
	}
	if cfg.SaveDir == "" || cfg.AutoAcceptEnabled || len(cfg.AutoAcceptDeviceIDs) != 0 {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	// Adding a device while AutoAcceptEnabled == false must NOT auto-accept.
	cfg = cfg.WithAddedAutoAcceptDevice("dev-b").WithAddedAutoAcceptDevice("dev-a").WithAddedAutoAcceptDevice("dev-b")
	if cfg.ShouldAutoAccept("dev-a") {
		t.Fatal("ShouldAutoAccept must be false when AutoAcceptEnabled is false")
	}

	// Enabling master toggle activates whitelist matching only for listed devices.
	cfg.AutoAcceptEnabled = true
	if !cfg.ShouldAutoAccept("dev-a") || !cfg.ShouldAutoAccept("dev-b") || cfg.ShouldAutoAccept("dev-c") {
		t.Fatalf("unexpected ShouldAutoAccept results for %+v", cfg)
	}

	customDir := filepath.Join(t.TempDir(), "saved")
	cfg.SaveDir = customDir
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	reloaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig reload: %v", err)
	}
	if reloaded.SaveDir != customDir || !reloaded.AutoAcceptEnabled || !slices.Equal(reloaded.AutoAcceptDeviceIDs, []string{"dev-a", "dev-b"}) {
		t.Fatalf("reloaded config mismatch: %+v", reloaded)
	}

	reloaded = reloaded.WithRemovedAutoAcceptDevice("dev-a")
	if reloaded.ShouldAutoAccept("dev-a") || !reloaded.ShouldAutoAccept("dev-b") {
		t.Fatalf("unexpected state after removal: %+v", reloaded)
	}
}

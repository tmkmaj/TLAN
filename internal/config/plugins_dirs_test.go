package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPluginsAndReleasesDirsConfig(t *testing.T) {
	dir := t.TempDir()
	cfg, err := newDefault()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Storage.DataDir = filepath.Join(dir, "data")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config validate failed: %v", err)
	}
	if got, want := cfg.PluginsDir(), filepath.Join(cfg.Storage.DataDir, "plugins"); got != want {
		t.Fatalf("PluginsDir() = %q, want %q", got, want)
	}
	if got, want := cfg.ReleasesDir(), filepath.Join(cfg.Storage.DataDir, "releases"); got != want {
		t.Fatalf("ReleasesDir() = %q, want %q", got, want)
	}
	if err := cfg.EnsureDataDir(); err != nil {
		t.Fatalf("EnsureDataDir failed: %v", err)
	}
	for _, sub := range []string{
		cfg.Storage.DataDir,
		filepath.Join(cfg.PluginsDir(), "artifacts"),
		cfg.ReleasesDir(),
	} {
		info, statErr := os.Stat(sub)
		if statErr != nil || !info.IsDir() {
			t.Fatalf("expected directory %q to exist, err=%v", sub, statErr)
		}
	}

	// Custom overrides in YAML are accepted and used.
	cfgPath := filepath.Join(dir, "tlan-config.yml")
	customPlugins := filepath.Join(dir, "custom-plugins")
	customReleases := filepath.Join(dir, "custom-releases")
	yamlBody := strings.Join([]string{
		"network:",
		"  name: TLAN",
		"  cidr: 10.240.0.0/24",
		"  join_code: join-secret-1234",
		"server:",
		"  listen: 127.0.0.1:8080",
		"  stun_listen: :3478",
		"  plugins_dir: " + filepath.ToSlash(customPlugins),
		"  releases_dir: " + filepath.ToSlash(customReleases),
		"storage:",
		"  data_dir: " + filepath.ToSlash(filepath.Join(dir, "data2")),
		"security:",
		"  admin_token: admin-secret-token-1234",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile with plugins_dir/releases_dir failed: %v", err)
	}
	if filepath.Clean(loaded.PluginsDir()) != filepath.Clean(customPlugins) {
		t.Fatalf("loaded.PluginsDir() = %q, want %q", loaded.PluginsDir(), customPlugins)
	}
	if filepath.Clean(loaded.ReleasesDir()) != filepath.Clean(customReleases) {
		t.Fatalf("loaded.ReleasesDir() = %q, want %q", loaded.ReleasesDir(), customReleases)
	}

	// Control characters are rejected.
	loaded.Server.PluginsDir = "bad\ndir"
	if err := loaded.Validate(); err == nil {
		t.Fatal("expected control character in plugins_dir to fail validation")
	}
}

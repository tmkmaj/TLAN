package filetransfer

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// Config persists user preferences for the built-in file-transfer plugin at
// <pluginsDir>/file-transfer/config.json.
type Config struct {
	SaveDir             string   `json:"save_dir"`
	AutoAcceptEnabled   bool     `json:"auto_accept_enabled"`
	AutoAcceptDeviceIDs []string `json:"auto_accept_device_ids,omitempty"`
}

// DefaultSaveDir returns <UserHomeDir>/Downloads/TLAN (falling back to temp dir).
func DefaultSaveDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(os.TempDir(), "TLAN-Downloads")
	}
	return filepath.Join(home, "Downloads", "TLAN")
}

// DefaultConfig returns the default file-transfer plugin configuration.
func DefaultConfig() Config {
	return Config{
		SaveDir:           DefaultSaveDir(),
		AutoAcceptEnabled: false,
	}
}

// Clone returns a deep copy of Config.
func (c Config) Clone() Config {
	c.AutoAcceptDeviceIDs = slices.Clone(c.AutoAcceptDeviceIDs)
	return c
}

// Normalized cleans SaveDir and deduplicates/sorts AutoAcceptDeviceIDs.
func (c Config) Normalized() Config {
	out := c.Clone()
	out.SaveDir = strings.TrimSpace(out.SaveDir)
	if out.SaveDir == "" {
		out.SaveDir = DefaultSaveDir()
	}
	if len(out.AutoAcceptDeviceIDs) > 0 {
		seen := make(map[string]struct{}, len(out.AutoAcceptDeviceIDs))
		clean := make([]string, 0, len(out.AutoAcceptDeviceIDs))
		for _, raw := range out.AutoAcceptDeviceIDs {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			clean = append(clean, id)
		}
		sort.Strings(clean)
		out.AutoAcceptDeviceIDs = clean
	} else {
		out.AutoAcceptDeviceIDs = nil
	}
	return out
}

// ShouldAutoAccept returns true only when the master AutoAcceptEnabled switch
// is on AND senderDeviceID is explicitly listed in AutoAcceptDeviceIDs.
func (c Config) ShouldAutoAccept(senderDeviceID string) bool {
	if !c.AutoAcceptEnabled || strings.TrimSpace(senderDeviceID) == "" {
		return false
	}
	return slices.Contains(c.AutoAcceptDeviceIDs, strings.TrimSpace(senderDeviceID))
}

// WithAddedAutoAcceptDevice returns a normalized copy with deviceID added to
// AutoAcceptDeviceIDs.
func (c Config) WithAddedAutoAcceptDevice(deviceID string) Config {
	out := c.Clone()
	id := strings.TrimSpace(deviceID)
	if id != "" {
		out.AutoAcceptDeviceIDs = append(out.AutoAcceptDeviceIDs, id)
	}
	return out.Normalized()
}

// WithRemovedAutoAcceptDevice returns a normalized copy with deviceID removed
// from AutoAcceptDeviceIDs.
func (c Config) WithRemovedAutoAcceptDevice(deviceID string) Config {
	out := c.Clone()
	id := strings.TrimSpace(deviceID)
	if id == "" || len(out.AutoAcceptDeviceIDs) == 0 {
		return out.Normalized()
	}
	filtered := make([]string, 0, len(out.AutoAcceptDeviceIDs))
	for _, existing := range out.AutoAcceptDeviceIDs {
		if existing != id {
			filtered = append(filtered, existing)
		}
	}
	out.AutoAcceptDeviceIDs = filtered
	return out.Normalized()
}

// LoadConfig loads file-transfer config from path, returning DefaultConfig if missing.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultConfig(), nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read file-transfer config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode file-transfer config: %w", err)
	}
	return cfg.Normalized(), nil
}

// SaveConfig atomically persists cfg to path via temp file + Sync + Rename.
func SaveConfig(path string, cfg Config) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	norm := cfg.Normalized()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create file-transfer config dir: %w", err)
	}
	encoded, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return fmt.Errorf("encode file-transfer config: %w", err)
	}
	encoded = append(encoded, '\n')

	tmp := filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", filepath.Base(path), randomHex(6)))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(encoded)
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(tmp)
		if wErr != nil {
			return wErr
		}
		if sErr != nil {
			return sErr
		}
		return cErr
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

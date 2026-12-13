package remotedesktop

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

// Config persists user preferences for the built-in remote-desktop plugin at
// <pluginsDir>/remote-desktop/config.json.
// Its AutoAccept whitelist is intentionally stored independently from
// file-transfer's whitelist so file-sharing trust never implicitly grants
// remote desktop control.
type Config struct {
	DefaultQuality      QualityPreset `json:"default_quality"`
	DefaultFPS          int           `json:"default_fps"` // 30, 60, 90, 120, or 0 (Auto Max)
	DefaultViewOnly     bool          `json:"default_view_only"`
	AutoAcceptEnabled   bool          `json:"auto_accept_enabled"`
	AutoAcceptDeviceIDs []string      `json:"auto_accept_device_ids,omitempty"`
	ShowHUD             bool          `json:"show_hud"`
	HUDDetailed         bool          `json:"hud_detailed"`
	ClipboardSync       bool          `json:"clipboard_sync"`
}

// DefaultConfig returns sensible, safe defaults for remote desktop.
func DefaultConfig() Config {
	return Config{
		DefaultQuality:    Quality1080p,
		DefaultFPS:        FPS60,
		DefaultViewOnly:   false,
		AutoAcceptEnabled: false,
		ShowHUD:           true,
		HUDDetailed:       false,
		ClipboardSync:     true,
	}
}

// Clone returns a deep copy of Config.
func (c Config) Clone() Config {
	c.AutoAcceptDeviceIDs = slices.Clone(c.AutoAcceptDeviceIDs)
	return c
}

// Normalized sanitizes preset values and deduplicates/sorts AutoAcceptDeviceIDs.
func (c Config) Normalized() Config {
	out := c.Clone()
	out.DefaultQuality = NormalizeQualityPreset(string(out.DefaultQuality))
	out.DefaultFPS = NormalizeFPSPreset(out.DefaultFPS)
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
// is enabled AND senderDeviceID is explicitly in AutoAcceptDeviceIDs.
func (c Config) ShouldAutoAccept(senderDeviceID string) bool {
	if !c.AutoAcceptEnabled || strings.TrimSpace(senderDeviceID) == "" {
		return false
	}
	return slices.Contains(c.AutoAcceptDeviceIDs, strings.TrimSpace(senderDeviceID))
}

// WithAddedAutoAcceptDevice returns a normalized copy with deviceID added.
func (c Config) WithAddedAutoAcceptDevice(deviceID string) Config {
	out := c.Clone()
	id := strings.TrimSpace(deviceID)
	if id != "" {
		out.AutoAcceptDeviceIDs = append(out.AutoAcceptDeviceIDs, id)
	}
	return out.Normalized()
}

// WithRemovedAutoAcceptDevice returns a normalized copy with deviceID removed.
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

// LoadConfig loads remote-desktop config from path, returning DefaultConfig if missing.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultConfig(), nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read remote-desktop config: %w", err)
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode remote-desktop config: %w", err)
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
		return fmt.Errorf("create remote-desktop config dir: %w", err)
	}
	encoded, err := json.MarshalIndent(norm, "", "  ")
	if err != nil {
		return fmt.Errorf("encode remote-desktop config: %w", err)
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
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

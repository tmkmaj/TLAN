package plugins

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/clientidentity"
)

const (
	stateFileName    = "state.json"
	manifestFileName = "manifest.json"
)

// InstalledPlugin describes a plugin recorded in the local client plugin store.
type InstalledPlugin struct {
	Manifest    core.PluginManifest `json:"manifest"`
	Enabled     bool                `json:"enabled"`
	InstalledAt time.Time           `json:"installed_at"`
	SourceURL   string              `json:"source_url,omitempty"`
	Sideloaded  bool                `json:"sideloaded,omitempty"`
	LocalDir    string              `json:"local_dir,omitempty"`
}

// Clone returns a deep copy of InstalledPlugin.
func (p InstalledPlugin) Clone() InstalledPlugin {
	p.Manifest = p.Manifest.Clone()
	return p
}

// StoreState is persisted atomically at <pluginsDir>/state.json.
type StoreState struct {
	Installed map[string]InstalledPlugin `json:"installed"`
}

// Store manages local plugin manifests, downloaded external binaries, and state.json.
type Store struct {
	rootDir string
}

// DefaultRootDir returns filepath.Join(clientidentity.ConfigDir(), "plugins").
func DefaultRootDir() (string, error) {
	cfgDir, err := clientidentity.ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "plugins"), nil
}

// NewStore creates a Store rooted at rootDir (or DefaultRootDir when rootDir is empty).
func NewStore(rootDir string) (*Store, error) {
	rootDir = strings.TrimSpace(rootDir)
	if rootDir == "" {
		var err error
		rootDir, err = DefaultRootDir()
		if err != nil {
			return nil, err
		}
	}
	abs, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve plugins root dir: %w", err)
	}
	return &Store{rootDir: abs}, nil
}

// RootDir returns the absolute root directory of the local plugin store.
func (s *Store) RootDir() string {
	return s.rootDir
}

// PluginDir returns <pluginsDir>/<pluginID>.
func (s *Store) PluginDir(pluginID string) string {
	return filepath.Join(s.rootDir, pluginID)
}

// PluginDataDir returns the persistent data/config directory for pluginID.
func (s *Store) PluginDataDir(pluginID string) string {
	return filepath.Join(s.rootDir, pluginID)
}

// ResolveEntrypoint validates entrypoint and returns its safe absolute path inside
// <pluginsDir>/<pluginID>, rejecting any path traversal outside the plugin folder.
func (s *Store) ResolveEntrypoint(pluginID, entrypoint string) (string, error) {
	if err := core.ValidatePluginID(pluginID); err != nil {
		return "", err
	}
	if err := core.ValidatePluginEntrypoint(entrypoint); err != nil {
		return "", err
	}
	pluginDir := s.PluginDir(pluginID)
	joined := filepath.Join(pluginDir, filepath.FromSlash(entrypoint))
	absPluginDir, err := filepath.Abs(pluginDir)
	if err != nil {
		return "", err
	}
	absTarget, err := filepath.Abs(joined)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absPluginDir, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("entrypoint %q escapes plugin directory", entrypoint)
	}
	return absTarget, nil
}

// LoadState loads <pluginsDir>/state.json. If it does not exist, an empty state
// is returned so all plugins (including built-in file-transfer) start uninstalled.
func (s *Store) LoadState() (StoreState, error) {
	statePath := filepath.Join(s.rootDir, stateFileName)
	raw, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return StoreState{Installed: make(map[string]InstalledPlugin)}, nil
	}
	if err != nil {
		return StoreState{}, fmt.Errorf("read plugin state: %w", err)
	}
	var state StoreState
	if err := json.Unmarshal(raw, &state); err != nil {
		return StoreState{}, fmt.Errorf("decode plugin state: %w", err)
	}
	if state.Installed == nil {
		state.Installed = make(map[string]InstalledPlugin)
	}
	for id, rec := range state.Installed {
		if rec.LocalDir == "" {
			rec.LocalDir = s.PluginDir(id)
			state.Installed[id] = rec
		}
	}
	return state, nil
}

// SaveState atomically persists state to <pluginsDir>/state.json via temp file + rename.
func (s *Store) SaveState(state StoreState) error {
	if state.Installed == nil {
		state.Installed = make(map[string]InstalledPlugin)
	}
	if err := os.MkdirAll(s.rootDir, 0o700); err != nil {
		return fmt.Errorf("create plugins directory: %w", err)
	}
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode plugin state: %w", err)
	}
	encoded = append(encoded, '\n')
	return writeFileAtomic(filepath.Join(s.rootDir, stateFileName), encoded, 0o600)
}

// InstallBuiltin prepares the local directory for a built-in plugin.
func (s *Store) InstallBuiltin(manifest core.PluginManifest) (InstalledPlugin, error) {
	if err := manifest.Validate(); err != nil {
		return InstalledPlugin{}, err
	}
	if manifest.Runtime != core.PluginRuntimeBuiltin {
		return InstalledPlugin{}, fmt.Errorf("plugin %q is not a builtin runtime", manifest.ID)
	}
	pluginDir := s.PluginDir(manifest.ID)
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		return InstalledPlugin{}, fmt.Errorf("create plugin directory: %w", err)
	}
	return InstalledPlugin{
		Manifest:    manifest.Clone(),
		Enabled:     true,
		InstalledAt: time.Now().UTC(),
		SourceURL:   manifest.DownloadURL,
		LocalDir:    pluginDir,
	}, nil
}

// InstallExternal downloads an external plugin binary using apiClient, verifies its
// SHA-256 against manifest.SHA256, rejects entrypoint path traversal, commits the
// binary atomically into <pluginsDir>/<id>/<entrypoint>, and writes manifest.json.
func (s *Store) InstallExternal(
	ctx context.Context,
	manifest core.PluginManifest,
	apiClient *clientapi.Client,
	onProgress func(written, total int64),
) (InstalledPlugin, error) {
	if err := manifest.ValidateExternalDownload(); err != nil {
		return InstalledPlugin{}, err
	}
	if apiClient == nil {
		return InstalledPlugin{}, errors.New("api client is required to download external plugin")
	}
	targetPath, err := s.ResolveEntrypoint(manifest.ID, manifest.Entrypoint)
	if err != nil {
		return InstalledPlugin{}, err
	}
	if err := os.MkdirAll(s.rootDir, 0o700); err != nil {
		return InstalledPlugin{}, fmt.Errorf("create plugins directory: %w", err)
	}

	tmpPath := filepath.Join(s.rootDir, fmt.Sprintf(".download-%s-%s.part", manifest.ID, randomHex(6)))
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o700)
	if err != nil {
		return InstalledPlugin{}, fmt.Errorf("create plugin staging file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	var gotSHA string
	var written int64
	if manifest.DownloadURL == core.PluginDownloadPath(manifest.ID) {
		gotSHA, written, err = apiClient.DownloadPlugin(ctx, manifest.ID, tmpFile, onProgress)
	} else {
		gotSHA, written, err = apiClient.DownloadPluginURL(ctx, manifest.DownloadURL, tmpFile, onProgress)
	}
	syncErr := tmpFile.Sync()
	closeErr := tmpFile.Close()
	if err != nil {
		return InstalledPlugin{}, fmt.Errorf("download plugin %q: %w", manifest.ID, err)
	}
	if syncErr != nil {
		return InstalledPlugin{}, fmt.Errorf("sync downloaded plugin %q: %w", manifest.ID, syncErr)
	}
	if closeErr != nil {
		return InstalledPlugin{}, fmt.Errorf("close downloaded plugin %q: %w", manifest.ID, closeErr)
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(manifest.SHA256))
	if !strings.EqualFold(gotSHA, expectedSHA) {
		return InstalledPlugin{}, fmt.Errorf("plugin %q sha256 mismatch: got %s, want %s", manifest.ID, gotSHA, expectedSHA)
	}
	if manifest.Size > 0 && written != manifest.Size {
		return InstalledPlugin{}, fmt.Errorf("plugin %q size mismatch: got %d, want %d", manifest.ID, written, manifest.Size)
	}

	pluginDir := s.PluginDir(manifest.ID)
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
		return InstalledPlugin{}, fmt.Errorf("create plugin target directory: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil && !os.IsPermission(err) {
		// Best-effort executable permission on Unix; ignored if unsupported on Windows.
		_ = err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return InstalledPlugin{}, fmt.Errorf("commit plugin binary %q: %w", manifest.ID, err)
	}
	cleanupTmp = false

	manifestCopy := manifest.Clone()
	if manifestCopy.Size == 0 {
		manifestCopy.Size = written
	}
	manifestBytes, err := json.MarshalIndent(manifestCopy, "", "  ")
	if err != nil {
		return InstalledPlugin{}, fmt.Errorf("encode plugin manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := writeFileAtomic(filepath.Join(pluginDir, manifestFileName), manifestBytes, 0o600); err != nil {
		return InstalledPlugin{}, fmt.Errorf("write plugin manifest: %w", err)
	}

	return InstalledPlugin{
		Manifest:    manifestCopy,
		Enabled:     true,
		InstalledAt: time.Now().UTC(),
		SourceURL:   manifestCopy.DownloadURL,
		Sideloaded:  false,
		LocalDir:    pluginDir,
	}, nil
}

// ScanSideloaded scans <pluginsDir>/*/manifest.json for user-developed or locally
// dropped external plugins whose entrypoint binary exists safely inside the folder.
func (s *Store) ScanSideloaded() ([]InstalledPlugin, error) {
	entries, err := os.ReadDir(s.rootDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan plugins directory: %w", err)
	}

	var found []InstalledPlugin
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		dirName := entry.Name()
		manifestPath := filepath.Join(s.rootDir, dirName, manifestFileName)
		raw, readErr := os.ReadFile(manifestPath)
		if readErr != nil {
			continue
		}
		var manifest core.PluginManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			continue
		}
		if manifest.ID != dirName {
			continue
		}
		if manifest.Runtime != core.PluginRuntimeExternal {
			continue
		}
		if err := manifest.Validate(); err != nil {
			continue
		}
		entryPath, err := s.ResolveEntrypoint(manifest.ID, manifest.Entrypoint)
		if err != nil {
			continue
		}
		info, err := os.Stat(entryPath)
		if err != nil || info.IsDir() {
			continue
		}
		found = append(found, InstalledPlugin{
			Manifest:    manifest.Clone(),
			Enabled:     true,
			InstalledAt: info.ModTime().UTC(),
			Sideloaded:  true,
			LocalDir:    s.PluginDir(manifest.ID),
		})
	}
	sort.Slice(found, func(i, j int) bool {
		return found[i].Manifest.ID < found[j].Manifest.ID
	})
	return found, nil
}

// RemovePluginFiles cleans up plugin files on uninstall. For external plugins,
// the entire <pluginsDir>/<id> directory is removed. For built-in plugins, only
// manifest.json (if present) is removed while preserving user config files.
func (s *Store) RemovePluginFiles(pluginID, runtime string) error {
	if err := core.ValidatePluginID(pluginID); err != nil {
		return err
	}
	pluginDir := s.PluginDir(pluginID)
	if runtime == core.PluginRuntimeExternal {
		if err := os.RemoveAll(pluginDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove plugin directory %q: %w", pluginID, err)
		}
		return nil
	}
	if err := os.Remove(filepath.Join(pluginDir, manifestFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", filepath.Base(dst), randomHex(6)))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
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
	if err := os.Rename(tmp, dst); err != nil {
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

package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/filelock"
)

var writeStateFile = writeDurableFile

func Open(path string) (*Store, error) {
	return openStore(path, nil)
}

// OpenLocked claims the single-writer process lock adjacent to path BEFORE
// reading state.json, inspecting .bak, or performing any recovery writes.
func OpenLocked(path string) (*Store, error) {
	lock, err := filelock.Acquire(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("storage single-writer lock %s: %w", path+".lock", err)
	}
	store, err := openStore(path, lock)
	if err != nil {
		_ = lock.Release()
		return nil, err
	}
	return store, nil
}

func decodeStateJSON(raw []byte) (State, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return State{}, errors.New("state file must contain a JSON object")
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return State{}, err
	}
	return state, nil
}

func openStore(path string, lock *filelock.Lock) (*Store, error) {
	s := &Store{path: path, lock: lock}
	normalizeState(&s.data)
	s.committed, _ = json.Marshal(s.data)
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		bakPath := path + ".bak"
		bakContents, bakErr := os.ReadFile(bakPath)
		if errors.Is(bakErr, os.ErrNotExist) {
			return s, nil
		}
		if bakErr != nil {
			return nil, fmt.Errorf("read backup state after missing primary: %w", bakErr)
		}
		recovered, decErr := decodeStateJSON(bakContents)
		if decErr != nil {
			return nil, fmt.Errorf("decode backup state after missing primary: %w", decErr)
		}
		slog.Warn("state file missing; recovered from backup", "path", path, "backup", bakPath)
		s.data = recovered
		normalizeState(&s.data)
		s.committed, _ = json.Marshal(s.data)
		if persistErr := s.persistLockedWithBackup(false); persistErr != nil {
			return nil, fmt.Errorf("restore missing state from backup: %w", persistErr)
		}
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	decoded, decErr := decodeStateJSON(contents)
	if decErr != nil {
		bakPath := path + ".bak"
		bakContents, bakErr := os.ReadFile(bakPath)
		if bakErr == nil {
			if recovered, bakDecErr := decodeStateJSON(bakContents); bakDecErr == nil {
				corruptPath := fmt.Sprintf("%s.corrupt.%d", path, time.Now().Unix())
				_ = os.WriteFile(corruptPath, contents, 0o600)
				slog.Warn("state file corrupt; recovered from backup", "path", path, "corrupt_backup", corruptPath, "error", decErr)
				s.data = recovered
				normalizeState(&s.data)
				s.committed, _ = json.Marshal(s.data)
				// Atomically replace primary via temp file + rename without touching .bak.
				if persistErr := s.persistLockedWithBackup(false); persistErr != nil {
					return nil, fmt.Errorf("restore state from backup: %w", persistErr)
				}
				return s, nil
			}
		}
		return nil, fmt.Errorf("decode state: %w", decErr)
	}
	s.data = decoded
	normalizeState(&s.data)
	s.committed, _ = json.Marshal(s.data)
	return s, nil
}

func writeDurableFile(targetPath string, contents []byte) error {
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(targetPath)+"-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(contents); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *Store) persistLocked() error {
	return s.persistLockedWithBackup(true)
}

func (s *Store) persistLockedWithBackup(writeBackup bool) (err error) {
	// Failed writes must not commit the mutation only in RAM.
	defer func() {
		if err != nil {
			var previous State
			if json.Unmarshal(s.committed, &previous) == nil {
				s.data = previous
				normalizeState(&s.data)
			}
		}
	}()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	contents, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	if writeBackup {
		if _, statErr := os.Stat(s.path); statErr == nil && len(s.committed) > 0 {
			_ = writeStateFile(s.path+".bak", s.committed)
		}
	}
	if err := writeStateFile(s.path, contents); err != nil {
		return err
	}
	s.committed = append([]byte(nil), contents...)
	return nil
}

func normalizeState(state *State) {
	if state.MemberCredentials == nil {
		state.MemberCredentials = make(map[string]MemberCredential)
	}
	if state.Networks == nil {
		state.Networks = make(map[string]Network)
	}
	if state.Devices == nil {
		state.Devices = make(map[string]RegisteredDevice)
	}
	if state.Candidates == nil {
		state.Candidates = make(map[string]CandidateRecord)
	}
	if state.Diagnostics == nil {
		state.Diagnostics = make(map[string][]DiagnosticReport)
	}
	if state.Plugins == nil {
		state.Plugins = make(map[string]core.PluginManifest)
	}
	if state.ClientReleases == nil {
		state.ClientReleases = make(map[string]core.ClientRelease)
	}
	if state.ChannelPlugins != nil {
		if normalized, err := state.ChannelPlugins.Normalized(); err == nil {
			state.ChannelPlugins = &normalized
		} else {
			zero := core.ChannelPluginConfig{}
			state.ChannelPlugins = &zero
		}
	}
	for id, n := range state.Networks {
		if n.Devices == nil {
			n.Devices = make(map[string]Device)
			state.Networks[id] = n
		}
	}
}

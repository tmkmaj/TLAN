package storage

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
)

// ErrBuiltinPlugin is returned when attempting to delete or overwrite a built-in plugin.
var ErrBuiltinPlugin = errors.New("built-in plugin cannot be modified or deleted")

// DataDir returns the directory containing the store's state file.
func (s *Store) DataDir() string {
	if s == nil || strings.TrimSpace(s.path) == "" {
		return ""
	}
	return filepath.Dir(s.path)
}

// ChannelPluginConfig returns the effective channel plugin configuration.
// HidePluginMenu is automatically enforced to false whenever DefaultPlugins is non-empty.
func (s *Store) ChannelPluginConfig() core.ChannelPluginConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.ChannelPlugins == nil {
		return core.ChannelPluginConfig{}
	}
	normalized, err := s.data.ChannelPlugins.Normalized()
	if err != nil {
		return core.ChannelPluginConfig{}
	}
	return normalized.Clone()
}

// SetChannelPluginConfig validates and persists the channel's recommended
// default plugins and menu visibility preference. Every plugin ID in
// DefaultPlugins must exist in the catalog, and HidePluginMenu is enforced to
// false whenever DefaultPlugins is non-empty.
func (s *Store) SetChannelPluginConfig(cfg core.ChannelPluginConfig) (core.ChannelPluginConfig, error) {
	normalized, err := cfg.Normalized()
	if err != nil {
		return core.ChannelPluginConfig{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range normalized.DefaultPlugins {
		if core.IsBuiltinPluginID(id) {
			continue
		}
		if _, ok := s.data.Plugins[id]; !ok {
			return core.ChannelPluginConfig{}, fmt.Errorf("%w: plugin %q is not in catalog", ErrNotFound, id)
		}
	}
	saved := normalized.Clone()
	s.data.ChannelPlugins = &saved
	if err := s.persistLocked(); err != nil {
		return core.ChannelPluginConfig{}, err
	}
	return normalized.Clone(), nil
}

// PluginCatalog returns the complete plugin catalog, always synthesizing the
// canonical built-in manifests alongside any administrator-registered plugins.
func (s *Store) PluginCatalog() []core.PluginManifest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	builtins := core.BuiltinPluginManifests()
	items := make([]core.PluginManifest, 0, len(builtins)+len(s.data.Plugins))
	items = append(items, builtins...)
	custom := make([]core.PluginManifest, 0, len(s.data.Plugins))
	for id, manifest := range s.data.Plugins {
		if core.IsBuiltinPluginID(id) {
			continue
		}
		custom = append(custom, manifest.Clone())
	}
	sort.Slice(custom, func(i, j int) bool { return custom[i].ID < custom[j].ID })
	items = append(items, custom...)
	return items
}

// GetPlugin retrieves a plugin manifest by ID from the catalog (including built-ins).
func (s *Store) GetPlugin(pluginID string) (core.PluginManifest, bool) {
	pluginID = strings.TrimSpace(pluginID)
	if builtin, ok := core.BuiltinPluginManifest(pluginID); ok {
		return builtin, true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.data.Plugins[pluginID]
	if !ok {
		return core.PluginManifest{}, false
	}
	return m.Clone(), true
}

// UpsertPlugin validates and stores a custom external plugin manifest.
func (s *Store) UpsertPlugin(manifest core.PluginManifest) (core.PluginManifest, error) {
	if core.IsBuiltinPluginID(manifest.ID) || manifest.Runtime == core.PluginRuntimeBuiltin || manifest.Builtin {
		return core.PluginManifest{}, ErrBuiltinPlugin
	}
	if strings.TrimSpace(manifest.Sandbox) == "" {
		manifest.Sandbox = core.PluginSandboxRestricted
	}
	if strings.TrimSpace(manifest.Platform) == "" {
		manifest.Platform = core.ReleasePlatformWindowsAMD64
	}
	manifest.Builtin = false
	if manifest.PublishedAt.IsZero() {
		manifest.PublishedAt = time.Now().UTC()
	}
	if err := manifest.ValidateExternalDownload(); err != nil {
		return core.PluginManifest{}, err
	}
	stored := manifest.Clone()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Plugins == nil {
		s.data.Plugins = make(map[string]core.PluginManifest)
	}
	s.data.Plugins[stored.ID] = stored
	if err := s.persistLocked(); err != nil {
		return core.PluginManifest{}, err
	}
	return stored.Clone(), nil
}

// DeletePlugin removes a custom plugin from the catalog and strips it from
// ChannelPlugins.DefaultPlugins if referenced. Built-in plugins cannot be deleted.
func (s *Store) DeletePlugin(pluginID string) (core.PluginManifest, error) {
	pluginID = strings.TrimSpace(pluginID)
	if core.IsBuiltinPluginID(pluginID) {
		return core.PluginManifest{}, ErrBuiltinPlugin
	}
	if err := core.ValidatePluginID(pluginID); err != nil {
		return core.PluginManifest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.data.Plugins[pluginID]
	if !ok {
		return core.PluginManifest{}, ErrNotFound
	}
	delete(s.data.Plugins, pluginID)
	if s.data.ChannelPlugins != nil && len(s.data.ChannelPlugins.DefaultPlugins) > 0 {
		filtered := make([]string, 0, len(s.data.ChannelPlugins.DefaultPlugins))
		for _, id := range s.data.ChannelPlugins.DefaultPlugins {
			if id != pluginID {
				filtered = append(filtered, id)
			}
		}
		updated := core.ChannelPluginConfig{
			DefaultPlugins: filtered,
			HidePluginMenu: s.data.ChannelPlugins.HidePluginMenu,
		}
		if norm, err := updated.Normalized(); err == nil {
			s.data.ChannelPlugins = &norm
		}
	}
	if err := s.persistLocked(); err != nil {
		return core.PluginManifest{}, err
	}
	return existing.Clone(), nil
}

// SetDeviceInstalledPlugins updates the sorted, deduplicated set of installed
// plugin IDs advertised by a device. If unchanged, the state file is not rewritten.
func (s *Store) SetDeviceInstalledPlugins(networkID, deviceID string, plugins []string) (Device, error) {
	normalized, err := core.NormalizePluginIDs(plugins)
	if err != nil {
		return Device{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	network, ok := s.data.Networks[networkID]
	if !ok {
		return Device{}, ErrNotFound
	}
	member, ok := network.Devices[deviceID]
	if !ok {
		return Device{}, ErrNotFound
	}
	if member.Blocked {
		return Device{}, ErrBlocked
	}
	registered, hasRegistered := s.data.Devices[deviceID]
	if hasRegistered && registered.Blocked {
		return Device{}, ErrBlocked
	}
	if slices.Equal(member.InstalledPlugins, normalized) && (!hasRegistered || slices.Equal(registered.InstalledPlugins, normalized)) {
		return cloneDevice(member), nil
	}
	member.InstalledPlugins = slices.Clone(normalized)
	network.Devices[deviceID] = member
	s.data.Networks[networkID] = network
	if hasRegistered {
		registered.InstalledPlugins = slices.Clone(normalized)
		s.data.Devices[deviceID] = registered
	}
	if err := s.persistLocked(); err != nil {
		return Device{}, err
	}
	return cloneDevice(member), nil
}

// ClientRelease retrieves the hosted client release metadata for platform.
func (s *Store) ClientRelease(platform string) (core.ClientRelease, bool) {
	platform = strings.TrimSpace(platform)
	s.mu.RLock()
	defer s.mu.RUnlock()
	rel, ok := s.data.ClientReleases[platform]
	return rel, ok
}

// ListClientReleases returns all hosted client releases sorted by platform.
func (s *Store) ListClientReleases() []core.ClientRelease {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.ClientRelease, 0, len(s.data.ClientReleases))
	for _, rel := range s.data.ClientReleases {
		out = append(out, rel)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Platform < out[j].Platform })
	return out
}

// SetClientRelease validates and persists hosted client release metadata for rel.Platform.
func (s *Store) SetClientRelease(rel core.ClientRelease) (core.ClientRelease, error) {
	if rel.PublishedAt.IsZero() {
		rel.PublishedAt = time.Now().UTC()
	}
	if err := rel.Validate(); err != nil {
		return core.ClientRelease{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.ClientReleases == nil {
		s.data.ClientReleases = make(map[string]core.ClientRelease)
	}
	s.data.ClientReleases[rel.Platform] = rel
	if err := s.persistLocked(); err != nil {
		return core.ClientRelease{}, err
	}
	return rel, nil
}

// DeleteClientRelease removes hosted client release metadata for platform.
func (s *Store) DeleteClientRelease(platform string) (core.ClientRelease, error) {
	platform = strings.TrimSpace(platform)
	if err := core.ValidateReleasePlatform(platform); err != nil {
		return core.ClientRelease{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.data.ClientReleases[platform]
	if !ok {
		return core.ClientRelease{}, ErrNotFound
	}
	delete(s.data.ClientReleases, platform)
	if err := s.persistLocked(); err != nil {
		return core.ClientRelease{}, err
	}
	return existing, nil
}

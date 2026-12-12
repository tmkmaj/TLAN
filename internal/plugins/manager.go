package plugins

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

// BuiltinPlugin is implemented by in-process built-in plugins (such as file-transfer)
// so they share the exact same install, enable, disable, and context lifecycle as external plugins.
type BuiltinPlugin interface {
	ID() string
	Enable(ctx context.Context, dataDir string, runtimeCtx pluginsdk.ContextUpdateParams) error
	Disable(ctx context.Context) error
	UpdateContext(ctx context.Context, runtimeCtx pluginsdk.ContextUpdateParams) error
}

// BuiltinActionPlugin may optionally be implemented by a BuiltinPlugin to handle InvokeAction.
type BuiltinActionPlugin interface {
	InvokeAction(ctx context.Context, params pluginsdk.InvokeActionParams) (pluginsdk.InvokeActionResult, error)
}

// ResolvedUIAction pairs a plugin's manifest UI action with peer mutual-install state
// so the desktop UI can render context menu entries cleanly.
type ResolvedUIAction struct {
	PluginID      string
	PluginName    string
	PluginNameZH  string
	Action        core.PluginUIAction
	PeerHasPlugin bool
}

// ManagerOptions configures a client plugin Manager.
type ManagerOptions struct {
	RootDir     string
	HostVersion string
	Callbacks   HostCallbacks
}

// Manager coordinates local plugin storage, voluntary installation/uninstallation,
// local sideload discovery, built-in plugin engines, and out-of-process JSON-RPC hosts.
type Manager struct {
	store       *Store
	hostVersion string
	callbacks   HostCallbacks

	mu         sync.RWMutex
	installed  map[string]InstalledPlugin
	builtins   map[string]BuiltinPlugin
	hosts      map[string]*RPCHost
	runtimeCtx pluginsdk.ContextUpdateParams
	active     bool
}

// NewManager loads persisted plugin state (starting empty on fresh installs so
// built-in plugins like file-transfer remain voluntarily uninstalled until explicitly
// installed) and discovers any sideloaded external plugins under <pluginsDir>/*/manifest.json.
func NewManager(opts ManagerOptions) (*Manager, error) {
	store, err := NewStore(opts.RootDir)
	if err != nil {
		return nil, err
	}
	if opts.HostVersion == "" {
		opts.HostVersion = core.CurrentVersion
	}
	state, err := store.LoadState()
	if err != nil {
		return nil, err
	}
	m := &Manager{
		store:       store,
		hostVersion: opts.HostVersion,
		callbacks:   opts.Callbacks,
		installed:   state.Installed,
		builtins:    make(map[string]BuiltinPlugin),
		hosts:       make(map[string]*RPCHost),
	}
	if err := m.syncBuiltinManifests(); err != nil {
		return nil, err
	}
	if _, err := m.ScanLocalPlugins(); err != nil {
		return nil, err
	}
	return m, nil
}

// syncBuiltinManifests updates persisted manifests for already-installed
// built-in plugins whenever TLAN ships a newer official built-in plugin
// version or metadata, preserving user Enabled/InstalledAt state.
func (m *Manager) syncBuiltinManifests() error {
	m.mu.Lock()
	changed := false
	for id, rec := range m.installed {
		if rec.Sideloaded || rec.Manifest.Runtime != core.PluginRuntimeBuiltin {
			continue
		}
		canonical, ok := core.BuiltinPluginManifest(id)
		if !ok {
			continue
		}
		if rec.Manifest.Version != canonical.Version ||
			rec.Manifest.Repository != canonical.Repository ||
			rec.Manifest.MinClientVersion != canonical.MinClientVersion ||
			rec.Manifest.Changelog != canonical.Changelog ||
			rec.Manifest.Description != canonical.Description ||
			rec.Manifest.DescriptionZH != canonical.DescriptionZH {
			rec.Manifest = canonical
			m.installed[id] = rec
			changed = true
		}
	}
	var snapshot StoreState
	if changed {
		snapshot = m.stateSnapshotLocked()
	}
	m.mu.Unlock()
	if changed {
		return m.store.SaveState(snapshot)
	}
	return nil
}

// RootDir returns the local plugin store root (<ConfigDir>/plugins).
func (m *Manager) RootDir() string {
	return m.store.RootDir()
}

// PluginDir returns <pluginsDir>/<pluginID>.
func (m *Manager) PluginDir(pluginID string) string {
	return m.store.PluginDir(pluginID)
}

// PluginDataDir returns the persistent data/config directory for pluginID.
func (m *Manager) PluginDataDir(pluginID string) string {
	return m.store.PluginDataDir(pluginID)
}

// RegisterBuiltin attaches an in-process built-in plugin implementation (e.g. file-transfer).
// Registering does NOT install or enable the plugin; it only binds its runtime handler.
func (m *Manager) RegisterBuiltin(p BuiltinPlugin) {
	if p == nil || p.ID() == "" {
		return
	}
	m.mu.Lock()
	m.builtins[p.ID()] = p
	m.mu.Unlock()
}

// ScanLocalPlugins scans <pluginsDir>/*/manifest.json for user-dropped external
// plugins and reconciles them with state.json.
func (m *Manager) ScanLocalPlugins() ([]InstalledPlugin, error) {
	scanned, err := m.store.ScanSideloaded()
	if err != nil {
		return nil, err
	}
	scannedByID := make(map[string]InstalledPlugin, len(scanned))
	for _, rec := range scanned {
		scannedByID[rec.Manifest.ID] = rec
	}

	m.mu.Lock()
	changed := false
	// Remove sideloaded records whose folder/binary was deleted from disk.
	for id, existing := range m.installed {
		if existing.Sideloaded {
			if _, ok := scannedByID[id]; !ok {
				delete(m.installed, id)
				changed = true
			}
		} else if existing.Manifest.Runtime == core.PluginRuntimeExternal {
			// Verify installed external binary still exists; if deleted externally, keep record disabled or refresh manifest.
			if entryPath, resolveErr := m.store.ResolveEntrypoint(id, existing.Manifest.Entrypoint); resolveErr == nil {
				if _, statErr := os.Stat(entryPath); errors.Is(statErr, os.ErrNotExist) {
					existing.Enabled = false
					m.installed[id] = existing
					changed = true
				}
			}
		}
	}
	// Merge newly discovered or updated sideloaded plugins while preserving user's Enabled flag.
	for id, discovered := range scannedByID {
		if existing, ok := m.installed[id]; ok {
			if existing.Sideloaded {
				discovered.Enabled = existing.Enabled
				if !existing.InstalledAt.IsZero() {
					discovered.InstalledAt = existing.InstalledAt
				}
				m.installed[id] = discovered
				changed = true
			}
			continue
		}
		m.installed[id] = discovered
		changed = true
	}
	var snapshot StoreState
	if changed {
		snapshot = m.stateSnapshotLocked()
	}
	m.mu.Unlock()

	if changed {
		if err := m.store.SaveState(snapshot); err != nil {
			return nil, err
		}
	}
	return scanned, nil
}

// InstalledPlugins returns all locally installed plugins sorted by ID.
func (m *Manager) InstalledPlugins() []InstalledPlugin {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]InstalledPlugin, 0, len(m.installed))
	for _, rec := range m.installed {
		out = append(out, rec.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Manifest.ID < out[j].Manifest.ID
	})
	return out
}

// InstalledPluginIDs returns sorted IDs of currently installed AND enabled plugins,
// suitable for advertising via clientapi.Client.SetInstalledPlugins.
func (m *Manager) InstalledPluginIDs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.installed))
	for id, rec := range m.installed {
		if rec.Enabled {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// GetInstalled looks up an installed plugin record by ID.
func (m *Manager) GetInstalled(pluginID string) (InstalledPlugin, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.installed[pluginID]
	if !ok {
		return InstalledPlugin{}, false
	}
	return rec.Clone(), true
}

// IsInstalled reports whether pluginID is installed (enabled or disabled).
func (m *Manager) IsInstalled(pluginID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.installed[pluginID]
	return ok
}

// IsEnabled reports whether pluginID is both installed and enabled.
func (m *Manager) IsEnabled(pluginID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.installed[pluginID]
	return ok && rec.Enabled
}

// InstalledVersion returns the installed semantic version string for pluginID,
// or an empty string if the plugin is not installed.
func (m *Manager) InstalledVersion(pluginID string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.installed[pluginID]
	if !ok {
		return ""
	}
	return rec.Manifest.Version
}

// HasUpdate reports whether catalog advertises a strictly newer version than
// the currently installed plugin (non-sideloaded).
func (m *Manager) HasUpdate(pluginID string, catalog core.PluginManifest) bool {
	m.mu.RLock()
	rec, ok := m.installed[pluginID]
	m.mu.RUnlock()
	if !ok || rec.Sideloaded {
		return false
	}
	return core.IsPluginUpdateAvailable(rec.Manifest.Version, catalog.Version)
}

// Install voluntarily installs a built-in or external plugin, verifies integrity,
// persists state.json, and enables/starts it if applicable.
func (m *Manager) Install(
	ctx context.Context,
	manifest core.PluginManifest,
	apiClient *clientapi.Client,
	onProgress func(written, total int64),
) (InstalledPlugin, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := manifest.Validate(); err != nil {
		return InstalledPlugin{}, err
	}

	// Stop existing external host before replacing its binary on Windows.
	_ = m.StopPlugin(ctx, manifest.ID)

	var rec InstalledPlugin
	var err error
	switch manifest.Runtime {
	case core.PluginRuntimeBuiltin:
		rec, err = m.store.InstallBuiltin(manifest)
	case core.PluginRuntimeExternal:
		rec, err = m.store.InstallExternal(ctx, manifest, apiClient, onProgress)
	default:
		return InstalledPlugin{}, fmt.Errorf("unsupported plugin runtime %q", manifest.Runtime)
	}
	if err != nil {
		return InstalledPlugin{}, err
	}

	m.mu.Lock()
	m.installed[manifest.ID] = rec
	state := m.stateSnapshotLocked()
	builtin := m.builtins[manifest.ID]
	runtimeCtx := m.runtimeCtx
	active := m.active
	m.mu.Unlock()

	if err := m.store.SaveState(state); err != nil {
		return InstalledPlugin{}, err
	}

	if manifest.Runtime == core.PluginRuntimeBuiltin && builtin != nil {
		if err := builtin.Enable(ctx, m.store.PluginDataDir(manifest.ID), runtimeCtx); err != nil {
			return rec.Clone(), err
		}
	} else if manifest.Runtime == core.PluginRuntimeExternal && active {
		if err := m.StartPlugin(ctx, manifest.ID); err != nil {
			return rec.Clone(), err
		}
	}
	return rec.Clone(), nil
}

// Uninstall stops a plugin, disables its runtime (e.g. closing file-transfer's TCP
// listener), removes it from state.json, and cleans up its local files.
func (m *Manager) Uninstall(ctx context.Context, pluginID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.RLock()
	rec, ok := m.installed[pluginID]
	m.mu.RUnlock()
	if !ok {
		return nil
	}

	_ = m.StopPlugin(ctx, pluginID)

	m.mu.Lock()
	delete(m.installed, pluginID)
	state := m.stateSnapshotLocked()
	m.mu.Unlock()

	if err := m.store.SaveState(state); err != nil {
		return err
	}
	return m.store.RemovePluginFiles(pluginID, rec.Manifest.Runtime)
}

// SetEnabled enables or disables an already-installed plugin, starting or stopping
// its builtin engine or external RPC host accordingly.
func (m *Manager) SetEnabled(ctx context.Context, pluginID string, enabled bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	rec, ok := m.installed[pluginID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrPluginNotInstalled, pluginID)
	}
	rec.Enabled = enabled
	m.installed[pluginID] = rec
	state := m.stateSnapshotLocked()
	builtin := m.builtins[pluginID]
	runtimeCtx := m.runtimeCtx
	active := m.active
	m.mu.Unlock()

	if err := m.store.SaveState(state); err != nil {
		return err
	}
	if !enabled {
		return m.StopPlugin(ctx, pluginID)
	}
	if rec.Manifest.Runtime == core.PluginRuntimeBuiltin && builtin != nil {
		return builtin.Enable(ctx, m.store.PluginDataDir(pluginID), runtimeCtx)
	}
	if rec.Manifest.Runtime == core.PluginRuntimeExternal && active {
		return m.StartPlugin(ctx, pluginID)
	}
	return nil
}

// StartEnabled marks the manager active and starts all installed and enabled plugins.
func (m *Manager) StartEnabled(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	m.active = true
	ids := make([]string, 0, len(m.installed))
	for id, rec := range m.installed {
		if rec.Enabled {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	sort.Strings(ids)

	var errs []error
	for _, id := range ids {
		if err := m.StartPlugin(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// StartPlugin starts (or restarts) a single installed and enabled plugin.
func (m *Manager) StartPlugin(ctx context.Context, pluginID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.RLock()
	rec, ok := m.installed[pluginID]
	builtin := m.builtins[pluginID]
	runtimeCtx := m.runtimeCtx
	existingHost := m.hosts[pluginID]
	m.mu.RUnlock()

	if !ok {
		return fmt.Errorf("%w: %s", ErrPluginNotInstalled, pluginID)
	}
	if !rec.Enabled {
		return fmt.Errorf("plugin %q is disabled", pluginID)
	}

	if rec.Manifest.Runtime == core.PluginRuntimeBuiltin {
		if builtin == nil {
			return nil
		}
		return builtin.Enable(ctx, m.store.PluginDataDir(pluginID), runtimeCtx)
	}

	if existingHost != nil && existingHost.Status().State == StatusRunning {
		return nil
	}
	if existingHost != nil {
		_ = existingHost.Stop(ctx)
	}

	exePath, err := m.store.ResolveEntrypoint(pluginID, rec.Manifest.Entrypoint)
	if err != nil {
		return err
	}
	pluginDir := m.store.PluginDir(pluginID)
	dataDir := m.store.PluginDataDir(pluginID)
	host := NewRPCHost(RPCHostOptions{
		Manifest:    rec.Manifest,
		ExePath:     exePath,
		WorkDir:     pluginDir,
		PluginDir:   pluginDir,
		DataDir:     dataDir,
		HostVersion: m.hostVersion,
		Callbacks:   m.callbacks,
	})
	initParams := pluginsdk.InitializeParams{
		APIVersion:  pluginsdk.APIVersion,
		HostVersion: m.hostVersion,
		PluginDir:   pluginDir,
		DataDir:     dataDir,
		NetworkID:   runtimeCtx.NetworkID,
		DeviceID:    runtimeCtx.LocalDeviceID,
		VirtualIP:   runtimeCtx.LocalVirtualIP,
	}
	if _, err := host.Start(ctx, initParams); err != nil {
		m.mu.Lock()
		m.hosts[pluginID] = host
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	m.hosts[pluginID] = host
	latestCtx := m.runtimeCtx
	m.mu.Unlock()

	if latestCtx.Connected || len(latestCtx.Peers) > 0 {
		_ = host.UpdateContext(ctx, latestCtx)
	}
	return nil
}

// StopPlugin stops a running external plugin host or disables a built-in plugin.
func (m *Manager) StopPlugin(ctx context.Context, pluginID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	host := m.hosts[pluginID]
	delete(m.hosts, pluginID)
	builtin := m.builtins[pluginID]
	m.mu.Unlock()

	var errs []error
	if host != nil {
		if err := host.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if builtin != nil {
		if err := builtin.Disable(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// StopAll gracefully shuts down all running external plugin hosts and disables
// all built-in plugins (called during application shutdown or self-update).
func (m *Manager) StopAll(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	m.active = false
	hosts := make([]*RPCHost, 0, len(m.hosts))
	for id, h := range m.hosts {
		hosts = append(hosts, h)
		delete(m.hosts, id)
	}
	builtins := make([]BuiltinPlugin, 0, len(m.builtins))
	for _, b := range m.builtins {
		builtins = append(builtins, b)
	}
	m.mu.Unlock()

	var errs []error
	for _, h := range hosts {
		if err := h.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	for _, b := range builtins {
		if err := b.Disable(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// UpdateContext broadcasts live mesh connection and peer list state to all
// enabled built-in plugins and running external plugin hosts.
func (m *Manager) UpdateContext(ctx context.Context, runtimeCtx pluginsdk.ContextUpdateParams) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	m.runtimeCtx = runtimeCtx
	var activeBuiltins []BuiltinPlugin
	for id, b := range m.builtins {
		if rec, ok := m.installed[id]; ok && rec.Enabled {
			activeBuiltins = append(activeBuiltins, b)
		}
	}
	var runningHosts []*RPCHost
	for _, h := range m.hosts {
		if h.Status().State == StatusRunning {
			runningHosts = append(runningHosts, h)
		}
	}
	m.mu.Unlock()

	var errs []error
	for _, b := range activeBuiltins {
		if err := b.UpdateContext(ctx, runtimeCtx); err != nil {
			errs = append(errs, err)
		}
	}
	for _, h := range runningHosts {
		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := h.UpdateContext(callCtx, runtimeCtx); err != nil {
			errs = append(errs, err)
		}
		cancel()
	}
	return errors.Join(errs...)
}

// InvokeAction dispatches a manifest-declared action to an enabled plugin.
func (m *Manager) InvokeAction(ctx context.Context, pluginID string, params pluginsdk.InvokeActionParams) (pluginsdk.InvokeActionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.RLock()
	rec, ok := m.installed[pluginID]
	builtin := m.builtins[pluginID]
	host := m.hosts[pluginID]
	m.mu.RUnlock()

	if !ok || !rec.Enabled {
		return pluginsdk.InvokeActionResult{}, ErrLocalPluginNotInstalled
	}
	if rec.Manifest.Runtime == core.PluginRuntimeBuiltin {
		if actionPlugin, ok := builtin.(BuiltinActionPlugin); ok {
			return actionPlugin.InvokeAction(ctx, params)
		}
		return pluginsdk.InvokeActionResult{}, fmt.Errorf("builtin plugin %q does not implement InvokeAction", pluginID)
	}
	if host == nil || host.Status().State != StatusRunning {
		if err := m.StartPlugin(ctx, pluginID); err != nil {
			return pluginsdk.InvokeActionResult{}, err
		}
		m.mu.RLock()
		host = m.hosts[pluginID]
		m.mu.RUnlock()
	}
	if host == nil {
		return pluginsdk.InvokeActionResult{}, fmt.Errorf("plugin %q host is unavailable", pluginID)
	}
	return host.InvokeAction(ctx, params)
}

// RuntimeStatus returns the live runtime state for pluginID.
func (m *Manager) RuntimeStatus(pluginID string) RuntimeStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if host, ok := m.hosts[pluginID]; ok {
		return host.Status()
	}
	rec, ok := m.installed[pluginID]
	if ok && rec.Enabled && rec.Manifest.Runtime == core.PluginRuntimeBuiltin {
		return RuntimeStatus{
			PluginID:  pluginID,
			State:     StatusRunning,
			UpdatedAt: time.Now().UTC(),
		}
	}
	return RuntimeStatus{
		PluginID:  pluginID,
		State:     StatusStopped,
		UpdatedAt: time.Now().UTC(),
	}
}

// AllRuntimeStatuses returns a status map for all installed plugins.
func (m *Manager) AllRuntimeStatuses() map[string]RuntimeStatus {
	m.mu.RLock()
	ids := make([]string, 0, len(m.installed))
	for id := range m.installed {
		ids = append(ids, id)
	}
	m.mu.RUnlock()

	out := make(map[string]RuntimeStatus, len(ids))
	for _, id := range ids {
		out[id] = m.RuntimeStatus(id)
	}
	return out
}

// SyncToServer advertises the current InstalledPluginIDs() to the control server.
func (m *Manager) SyncToServer(apiClient *clientapi.Client, networkID core.NetworkID, deviceID core.DeviceID) (clientapi.Device, error) {
	if apiClient == nil {
		return clientapi.Device{}, errors.New("api client is required")
	}
	return apiClient.SetInstalledPlugins(networkID, deviceID, m.InstalledPluginIDs())
}

// UIActionsForPeer collects all peer_context UIActions declared by currently
// enabled plugins along with whether target advertises each plugin.
func (m *Manager) UIActionsForPeer(target clientapi.Device) []ResolvedUIAction {
	installed := m.InstalledPlugins()
	var actions []ResolvedUIAction
	for _, rec := range installed {
		if !rec.Enabled {
			continue
		}
		peerHas := PeerHasPlugin(target, rec.Manifest.ID)
		for _, act := range rec.Manifest.UIActions {
			if act.Scope != "peer_context" {
				continue
			}
			actions = append(actions, ResolvedUIAction{
				PluginID:      rec.Manifest.ID,
				PluginName:    rec.Manifest.Name,
				PluginNameZH:  rec.Manifest.NameZH,
				Action:        act,
				PeerHasPlugin: peerHas,
			})
		}
	}
	return actions
}

func (m *Manager) stateSnapshotLocked() StoreState {
	cloned := make(map[string]InstalledPlugin, len(m.installed))
	for id, rec := range m.installed {
		cloned[id] = rec.Clone()
	}
	return StoreState{Installed: cloned}
}

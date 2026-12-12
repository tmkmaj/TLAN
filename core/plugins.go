package core

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	PluginIDFileTransfer     = "file-transfer"
	PluginIDRemoteDesktop    = "remote-desktop"
	PluginRuntimeBuiltin     = "builtin"
	PluginRuntimeExternal    = "external"
	PluginAPIVersion         = 1
	PluginSandboxRestricted  = "restricted"
	PluginSandboxInteractive = "interactive"
	MaxInstalledPlugins      = 32

	// Independent semantic versions and standalone repository URLs for official
	// TLAN plugins (decoupled from TLAN core release versions).
	PluginVersionFileTransfer  = "1.0.0"
	PluginVersionRemoteDesktop = "1.1.1"
	PluginRepoFileTransfer     = "https://github.com/tmkmaj/tlan-plugin-file-transfer"
	PluginRepoRemoteDesktop    = "https://github.com/tmkmaj/tlan-plugin-remote-desktop"
)

var (
	pluginIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)
	sha256Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// PluginUIAction declares a user-facing action exposed by a plugin in the
// desktop client UI (either on a peer's context menu or inside the plugin panel).
type PluginUIAction struct {
	ID            string `json:"id"`
	LabelZH       string `json:"label_zh"`
	LabelEN       string `json:"label_en"`
	LabelRU       string `json:"label_ru,omitempty"`
	Scope         string `json:"scope"` // "peer_context" | "panel"
	RequireOnline bool   `json:"require_online,omitempty"`
	RequireMutual bool   `json:"require_mutual,omitempty"`
	MultiSelect   bool   `json:"multi_select,omitempty"`
}

// PluginPortSpec declares a virtual-LAN port bound by a plugin.
type PluginPortSpec struct {
	Proto string `json:"proto"` // "tcp" | "udp"
	Port  uint16 `json:"port"`
	Name  string `json:"name"`
}

// PluginManifest describes an installable TLAN plugin (either built-in or an
// out-of-process external plugin communicating over JSON-RPC 2.0 stdio).
type PluginManifest struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	NameZH           string           `json:"name_zh,omitempty"`
	Version          string           `json:"version"`
	APIVersion       int              `json:"api_version"`
	MinClientVersion string           `json:"min_client_version,omitempty"`
	Repository       string           `json:"repository,omitempty"`
	Changelog        string           `json:"changelog,omitempty"`
	Description      string           `json:"description"`
	DescriptionZH    string           `json:"description_zh,omitempty"`
	Author           string           `json:"author,omitempty"`
	Runtime          string           `json:"runtime"` // "builtin" | "external"
	Entrypoint       string           `json:"entrypoint,omitempty"`
	Sandbox          string           `json:"sandbox,omitempty"`  // "restricted" (default) | "interactive"
	Platform         string           `json:"platform,omitempty"` // "windows-amd64" | "any"
	MutualRequired   bool             `json:"mutual_required,omitempty"`
	Capabilities     []string         `json:"capabilities,omitempty"`
	Permissions      []string         `json:"permissions,omitempty"`
	Ports            []PluginPortSpec `json:"ports,omitempty"`
	UIActions        []PluginUIAction `json:"ui_actions,omitempty"`
	DownloadURL      string           `json:"download_url,omitempty"`
	SHA256           string           `json:"sha256,omitempty"`
	Size             int64            `json:"size,omitempty"`
	Builtin          bool             `json:"builtin,omitempty"`
	PublishedAt      time.Time        `json:"published_at,omitempty"`
}

// ChannelPluginConfig holds administrator-configured channel plugin settings.
// DefaultPlugins lists recommended channel plugins available from the server for
// voluntary download (never force-installed). HidePluginMenu can only be true
// when DefaultPlugins is empty; whenever len(DefaultPlugins) > 0, HidePluginMenu
// is automatically normalized to false.
type ChannelPluginConfig struct {
	DefaultPlugins []string `json:"default_plugins,omitempty"`
	HidePluginMenu bool     `json:"hide_plugin_menu,omitempty"`
}

// PluginCatalogResponse is returned by GET /api/v1/plugins and admin plugin list endpoints.
type PluginCatalogResponse struct {
	Catalog       []PluginManifest    `json:"catalog"`
	ChannelConfig ChannelPluginConfig `json:"channel_config"`
}

// PluginDownloadPath returns the canonical server-relative download path for a plugin.
func PluginDownloadPath(pluginID string) string {
	return "/api/v1/plugins/" + pluginID + "/download"
}

// ValidatePluginID checks that id matches ^[a-z0-9][a-z0-9-]{1,47}$.
func ValidatePluginID(id string) error {
	if !pluginIDPattern.MatchString(id) {
		return errors.New("invalid plugin ID: must match ^[a-z0-9][a-z0-9-]{1,47}$")
	}
	return nil
}

// ValidateSHA256Hex checks that value is a 64-character lowercase hexadecimal SHA-256 digest.
func ValidateSHA256Hex(value string) error {
	if !sha256Pattern.MatchString(value) {
		return errors.New("invalid sha256: must be 64 lowercase hex characters")
	}
	return nil
}

// NormalizePluginIDs trims, validates, deduplicates, and sorts a list of plugin IDs.
func NormalizePluginIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if err := ValidatePluginID(id); err != nil {
			return nil, fmt.Errorf("plugin %q: %w", raw, err)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
		if len(out) > MaxInstalledPlugins {
			return nil, fmt.Errorf("at most %d plugins are allowed", MaxInstalledPlugins)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Normalized validates and canonicalizes ChannelPluginConfig, enforcing the
// product rule that HidePluginMenu is always false whenever DefaultPlugins is non-empty.
func (c ChannelPluginConfig) Normalized() (ChannelPluginConfig, error) {
	defaults, err := NormalizePluginIDs(c.DefaultPlugins)
	if err != nil {
		return ChannelPluginConfig{}, fmt.Errorf("default_plugins: %w", err)
	}
	hide := c.HidePluginMenu
	if len(defaults) > 0 {
		hide = false
	}
	return ChannelPluginConfig{
		DefaultPlugins: defaults,
		HidePluginMenu: hide,
	}, nil
}

// Clone returns a deep copy of ChannelPluginConfig.
func (c ChannelPluginConfig) Clone() ChannelPluginConfig {
	return ChannelPluginConfig{
		DefaultPlugins: slices.Clone(c.DefaultPlugins),
		HidePluginMenu: c.HidePluginMenu,
	}
}

// ValidatePluginEntrypoint ensures an external plugin entrypoint is a safe
// relative path inside the plugin installation directory.
func ValidatePluginEntrypoint(entry string) error {
	entry = strings.TrimSpace(entry)
	if entry == "" || len(entry) > 255 {
		return errors.New("entrypoint must be 1-255 characters")
	}
	if strings.ContainsAny(entry, "\\:\x00\r\n") || hasControlRune(entry) {
		return errors.New("entrypoint contains disallowed characters")
	}
	if strings.HasPrefix(entry, "/") || strings.HasSuffix(entry, "/") {
		return errors.New("entrypoint must be a relative file path")
	}
	cleaned := path.Clean(entry)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") || cleaned != entry {
		return errors.New("entrypoint must not contain path traversal segments")
	}
	return nil
}

// Validate checks structural and security invariants of a PluginManifest.
// For external plugins uploaded via multipart, DownloadURL and SHA256 may be
// empty until populated by the server; call ValidateExternalDownload once
// download metadata is finalized.
func (m PluginManifest) Validate() error {
	if err := ValidatePluginID(m.ID); err != nil {
		return err
	}
	if name := strings.TrimSpace(m.Name); name == "" || len(name) > 128 || hasControlRune(name) {
		return errors.New("plugin name must be 1-128 non-control characters")
	}
	if len(m.NameZH) > 128 || hasControlRune(m.NameZH) {
		return errors.New("plugin name_zh is invalid")
	}
	if version := strings.TrimSpace(m.Version); version == "" || len(version) > 64 {
		return errors.New("plugin version is required")
	} else if _, _, err := ParseMajorMinor(version); err != nil {
		return fmt.Errorf("plugin version: %w", err)
	}
	if m.APIVersion != PluginAPIVersion {
		return fmt.Errorf("plugin api_version must be %d", PluginAPIVersion)
	}
	if minVer := strings.TrimSpace(m.MinClientVersion); minVer != "" {
		if len(minVer) > 64 {
			return errors.New("plugin min_client_version is invalid")
		}
		if _, _, err := ParseMajorMinor(minVer); err != nil {
			return fmt.Errorf("plugin min_client_version: %w", err)
		}
	}
	if repo := strings.TrimSpace(m.Repository); repo != "" {
		if err := ValidatePluginRepositoryURL(repo); err != nil {
			return err
		}
	}
	if len(m.Changelog) > 2048 || strings.ContainsRune(m.Changelog, '\x00') {
		return errors.New("plugin changelog is invalid")
	}
	if len(m.Description) > 1024 || strings.ContainsRune(m.Description, '\x00') {
		return errors.New("plugin description is invalid")
	}
	if len(m.DescriptionZH) > 1024 || strings.ContainsRune(m.DescriptionZH, '\x00') {
		return errors.New("plugin description_zh is invalid")
	}
	if len(m.Author) > 128 || hasControlRune(m.Author) {
		return errors.New("plugin author is invalid")
	}
	switch m.Runtime {
	case PluginRuntimeBuiltin:
		if strings.TrimSpace(m.Entrypoint) != "" {
			return errors.New("builtin plugin must not define entrypoint")
		}
	case PluginRuntimeExternal:
		if err := ValidatePluginEntrypoint(m.Entrypoint); err != nil {
			return err
		}
	default:
		return errors.New("plugin runtime must be builtin or external")
	}
	switch m.Sandbox {
	case "", PluginSandboxRestricted, PluginSandboxInteractive:
	default:
		return errors.New("plugin sandbox must be restricted or interactive")
	}
	if p := strings.TrimSpace(m.Platform); p != "" && p != "any" {
		if err := ValidateReleasePlatform(p); err != nil {
			return fmt.Errorf("plugin platform: %w", err)
		}
	}
	if len(m.Capabilities) > 32 {
		return errors.New("too many plugin capabilities")
	}
	for _, capName := range m.Capabilities {
		if strings.TrimSpace(capName) == "" || len(capName) > 64 || hasControlRune(capName) {
			return fmt.Errorf("invalid plugin capability %q", capName)
		}
	}
	if len(m.Permissions) > 32 {
		return errors.New("too many plugin permissions")
	}
	for _, perm := range m.Permissions {
		if strings.TrimSpace(perm) == "" || len(perm) > 128 || hasControlRune(perm) {
			return fmt.Errorf("invalid plugin permission %q", perm)
		}
	}
	if len(m.Ports) > 16 {
		return errors.New("too many plugin ports")
	}
	for _, spec := range m.Ports {
		if spec.Proto != "tcp" && spec.Proto != "udp" {
			return fmt.Errorf("invalid plugin port protocol %q", spec.Proto)
		}
		if spec.Port == 0 {
			return errors.New("plugin port must be 1-65535")
		}
		if len(spec.Name) > 64 || hasControlRune(spec.Name) {
			return errors.New("invalid plugin port name")
		}
	}
	if len(m.UIActions) > 16 {
		return errors.New("too many plugin ui_actions")
	}
	for _, action := range m.UIActions {
		if strings.TrimSpace(action.ID) == "" || len(action.ID) > 64 || hasControlRune(action.ID) {
			return errors.New("invalid plugin ui_action id")
		}
		if action.Scope != "peer_context" && action.Scope != "panel" {
			return fmt.Errorf("invalid plugin ui_action scope %q", action.Scope)
		}
		if strings.TrimSpace(action.LabelZH) == "" && strings.TrimSpace(action.LabelEN) == "" {
			return errors.New("plugin ui_action requires label_zh or label_en")
		}
		if len(action.LabelZH) > 64 || len(action.LabelEN) > 64 || len(action.LabelRU) > 64 ||
			hasControlRune(action.LabelZH) || hasControlRune(action.LabelEN) || hasControlRune(action.LabelRU) {
			return errors.New("plugin ui_action label is invalid")
		}
	}
	if m.DownloadURL != "" {
		if err := ValidatePluginDownloadURL(m.ID, m.DownloadURL); err != nil {
			return err
		}
	}
	if m.SHA256 != "" {
		if err := ValidateSHA256Hex(m.SHA256); err != nil {
			return err
		}
	}
	if m.Size < 0 {
		return errors.New("plugin size must not be negative")
	}
	return nil
}

// ValidateExternalDownload ensures an external plugin manifest carries a valid
// download URL (server-relative or HTTPS) and a 64-hex SHA-256 digest.
func (m PluginManifest) ValidateExternalDownload() error {
	if err := m.Validate(); err != nil {
		return err
	}
	if m.Runtime != PluginRuntimeExternal {
		return nil
	}
	if m.DownloadURL == "" {
		return errors.New("external plugin requires download_url")
	}
	if err := ValidatePluginDownloadURL(m.ID, m.DownloadURL); err != nil {
		return err
	}
	if err := ValidateSHA256Hex(m.SHA256); err != nil {
		return fmt.Errorf("external plugin requires valid sha256: %w", err)
	}
	return nil
}

// ValidatePluginDownloadURL accepts either the canonical server-relative download
// path for pluginID or an HTTPS URL without embedded user credentials.
func ValidatePluginDownloadURL(pluginID, rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return errors.New("download_url is required")
	}
	if rawURL == PluginDownloadPath(pluginID) {
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil {
		return errors.New("download_url must be the server plugin download path or an https:// URL")
	}
	return nil
}

// ValidatePluginRepositoryURL ensures an optional source repository URL uses
// HTTPS without embedded credentials or control characters.
func ValidatePluginRepositoryURL(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	if len(rawURL) > 512 || hasControlRune(rawURL) {
		return errors.New("plugin repository URL is invalid")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil {
		return errors.New("plugin repository must be an https:// URL")
	}
	return nil
}

// FormatPluginVersion normalizes a plugin version string to a display tag like "v1.0.0".
func FormatPluginVersion(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "v0.0.0"
	}
	trimmed = strings.TrimPrefix(trimmed, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	return "v" + trimmed
}

// IsPluginUpdateAvailable reports whether catalogVersion is strictly newer than
// installedVersion according to CompareSemVer.
func IsPluginUpdateAvailable(installedVersion, catalogVersion string) bool {
	if strings.TrimSpace(installedVersion) == "" || strings.TrimSpace(catalogVersion) == "" {
		return false
	}
	cmp, err := CompareSemVer(installedVersion, catalogVersion)
	if err != nil {
		return false
	}
	return cmp < 0
}

// Clone returns a deep copy of PluginManifest.
func (m PluginManifest) Clone() PluginManifest {
	m.Capabilities = slices.Clone(m.Capabilities)
	m.Permissions = slices.Clone(m.Permissions)
	m.Ports = slices.Clone(m.Ports)
	m.UIActions = slices.Clone(m.UIActions)
	return m
}

// BuiltinFileTransferManifest returns the canonical manifest for TLAN's built-in
// LAN file transfer plugin. It is always synthesized into the server catalog.
func BuiltinFileTransferManifest() PluginManifest {
	return PluginManifest{
		ID:               PluginIDFileTransfer,
		Name:             "File Transfer",
		NameZH:           "文件互传",
		Version:          PluginVersionFileTransfer,
		APIVersion:       PluginAPIVersion,
		MinClientVersion: "1.5.0",
		Repository:       PluginRepoFileTransfer,
		Changelog:        "v1.0.0: Direct encrypted LAN file transfer with consent dialog, auto-accept whitelist, and batch sending.",
		Description:      "Direct encrypted peer-to-peer file transfer over TLAN virtual LAN with consent and auto-accept whitelist.",
		DescriptionZH:    "基于 TLAN 虚拟局域网的加密点对点文件互传，支持接收确认、自动接收白名单与多人批量发送。",
		Author:           "TLAN",
		Runtime:          PluginRuntimeBuiltin,
		Sandbox:          PluginSandboxRestricted,
		Platform:         "any",
		MutualRequired:   true,
		Capabilities:     []string{"peer.tcp", "ui.panel", "ui.consent"},
		Permissions:      []string{"lan.tcp.19420", "filesystem.downloads"},
		Ports: []PluginPortSpec{
			{Proto: "tcp", Port: 19420, Name: "transfer"},
		},
		UIActions: []PluginUIAction{
			{
				ID:            "send_file",
				LabelZH:       "发送文件",
				LabelEN:       "Send File",
				LabelRU:       "Отправить файл",
				Scope:         "peer_context",
				RequireOnline: true,
				RequireMutual: true,
				MultiSelect:   true,
			},
		},
		Builtin: true,
	}
}

// BuiltinRemoteDesktopManifest returns the canonical manifest for TLAN's
// built-in low-latency Windows remote desktop plugin.
func BuiltinRemoteDesktopManifest() PluginManifest {
	return PluginManifest{
		ID:               PluginIDRemoteDesktop,
		Name:             "Remote Desktop",
		NameZH:           "远程桌面",
		Version:          PluginVersionRemoteDesktop,
		APIVersion:       PluginAPIVersion,
		MinClientVersion: "1.5.0",
		Repository:       PluginRepoRemoteDesktop,
		Changelog:        "v1.1.1: Fix unexpected 45s/60s session disconnects via bidirectional TCP control heartbeats & UDP liveness fallback; hide host mouse cursor from remote video frames (DXGI & GDI).",
		Description:      "Low-latency encrypted peer-to-peer Windows remote desktop over TLAN virtual LAN with dynamic resolution/FPS, browser-style detachable tabs, consent/auto-accept whitelist, and live network HUD.",
		DescriptionZH:    "基于 TLAN 虚拟局域网的低延迟加密 Windows 远程桌面，支持画质/帧率实时切换、多标签可拆出窗口、同意/自动同意白名单与实时网络监控 HUD。",
		Author:           "TLAN",
		Runtime:          PluginRuntimeBuiltin,
		Sandbox:          PluginSandboxInteractive,
		Platform:         ReleasePlatformWindowsAMD64,
		MutualRequired:   true,
		Capabilities:     []string{"peer.tcp", "peer.udp", "ui.panel", "ui.consent", "desktop.capture", "desktop.input"},
		Permissions:      []string{"lan.tcp.19430", "lan.udp.19431", "desktop.capture", "desktop.input"},
		Ports: []PluginPortSpec{
			{Proto: "tcp", Port: 19430, Name: "rdp-control"},
			{Proto: "udp", Port: 19431, Name: "rdp-video"},
		},
		UIActions: []PluginUIAction{
			{
				ID:            "remote_control",
				LabelZH:       "远程控制",
				LabelEN:       "Remote Control",
				LabelRU:       "Удалённый рабочий стол",
				Scope:         "peer_context",
				RequireOnline: true,
				RequireMutual: true,
				MultiSelect:   true,
			},
		},
		Builtin: true,
	}
}

// BuiltinPluginManifests returns all canonical built-in plugin manifests
// synthesized into every TLAN server catalog.
func BuiltinPluginManifests() []PluginManifest {
	return []PluginManifest{
		BuiltinFileTransferManifest(),
		BuiltinRemoteDesktopManifest(),
	}
}

// BuiltinPluginManifest returns the canonical manifest for a built-in plugin ID.
func BuiltinPluginManifest(id string) (PluginManifest, bool) {
	switch strings.TrimSpace(id) {
	case PluginIDFileTransfer:
		return BuiltinFileTransferManifest(), true
	case PluginIDRemoteDesktop:
		return BuiltinRemoteDesktopManifest(), true
	default:
		return PluginManifest{}, false
	}
}

// IsBuiltinPluginID reports whether id refers to a canonical built-in TLAN plugin.
func IsBuiltinPluginID(id string) bool {
	_, ok := BuiltinPluginManifest(id)
	return ok
}

func hasControlRune(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

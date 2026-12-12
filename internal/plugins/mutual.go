package plugins

import (
	"errors"
	"slices"
	"strings"

	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

var (
	// ErrLocalPluginNotInstalled indicates the local user has not installed or enabled the required plugin.
	ErrLocalPluginNotInstalled = errors.New("local_plugin_not_installed: local plugin is not installed or enabled")

	// ErrPeerPluginNotInstalled indicates the target peer does not have the required plugin installed.
	ErrPeerPluginNotInstalled = errors.New("peer_plugin_not_installed: 对方没有安装此插件 / The peer does not have this plugin installed")
)

// PeerPluginNotInstalledMessage returns the localized user-facing error message
// when a target peer has not installed the required plugin.
func PeerPluginNotInstalledMessage(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "en":
		return "The peer does not have this plugin installed"
	case "ru":
		return "У собеседника не установлен этот плагин"
	default:
		return "对方没有安装此插件"
	}
}

// PeerHasPlugin reports whether target advertises pluginID in its InstalledPlugins list.
func PeerHasPlugin(target clientapi.Device, pluginID string) bool {
	if pluginID == "" {
		return false
	}
	return slices.Contains(target.InstalledPlugins, pluginID)
}

// CheckMutualInstalled verifies that both the local user and the target peer
// have pluginID installed and enabled.
func CheckMutualInstalled(pluginID string, target clientapi.Device, localInstalled bool) error {
	if !localInstalled {
		return ErrLocalPluginNotInstalled
	}
	if !PeerHasPlugin(target, pluginID) {
		return ErrPeerPluginNotInstalled
	}
	return nil
}

// CheckMutualBatch partitions targets into peers that have pluginID installed
// (ready) and peers that do not (missing). When localInstalled is false, ready
// is empty and all targets are returned in missing.
func CheckMutualBatch(pluginID string, targets []clientapi.Device, localInstalled bool) (ready []clientapi.Device, missing []clientapi.Device) {
	if len(targets) == 0 {
		return nil, nil
	}
	if !localInstalled {
		return nil, slices.Clone(targets)
	}
	for _, target := range targets {
		if PeerHasPlugin(target, pluginID) {
			ready = append(ready, target)
		} else {
			missing = append(missing, target)
		}
	}
	return ready, missing
}

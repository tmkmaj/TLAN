package plugins

import (
	"errors"
	"testing"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

func TestCheckMutualInstalled(t *testing.T) {
	peerWith := clientapi.Device{
		ID:               "dev-b",
		Name:             "Bob",
		Online:           true,
		InstalledPlugins: []string{core.PluginIDFileTransfer},
	}
	peerWithout := clientapi.Device{
		ID:               "dev-c",
		Name:             "Carol",
		Online:           true,
		InstalledPlugins: nil,
	}

	if err := CheckMutualInstalled(core.PluginIDFileTransfer, peerWith, true); err != nil {
		t.Fatalf("expected mutual check pass, got %v", err)
	}
	if err := CheckMutualInstalled(core.PluginIDFileTransfer, peerWith, false); !errors.Is(err, ErrLocalPluginNotInstalled) {
		t.Fatalf("expected ErrLocalPluginNotInstalled, got %v", err)
	}
	if err := CheckMutualInstalled(core.PluginIDFileTransfer, peerWithout, true); !errors.Is(err, ErrPeerPluginNotInstalled) {
		t.Fatalf("expected ErrPeerPluginNotInstalled, got %v", err)
	}
	if got := PeerPluginNotInstalledMessage("zh"); got != "对方没有安装此插件" {
		t.Fatalf("zh message = %q", got)
	}
	if got := PeerPluginNotInstalledMessage("en"); got != "The peer does not have this plugin installed" {
		t.Fatalf("en message = %q", got)
	}
	if got := PeerPluginNotInstalledMessage("ru"); got != "У собеседника не установлен этот плагин" {
		t.Fatalf("ru message = %q", got)
	}
}

func TestCheckMutualBatch(t *testing.T) {
	targets := []clientapi.Device{
		{ID: "dev-1", InstalledPlugins: []string{core.PluginIDFileTransfer}},
		{ID: "dev-2", InstalledPlugins: []string{"other-plugin"}},
		{ID: "dev-3", InstalledPlugins: []string{"other-plugin", core.PluginIDFileTransfer}},
	}

	ready, missing := CheckMutualBatch(core.PluginIDFileTransfer, targets, true)
	if len(ready) != 2 || ready[0].ID != "dev-1" || ready[1].ID != "dev-3" {
		t.Fatalf("ready = %+v", ready)
	}
	if len(missing) != 1 || missing[0].ID != "dev-2" {
		t.Fatalf("missing = %+v", missing)
	}

	ready, missing = CheckMutualBatch(core.PluginIDFileTransfer, targets, false)
	if len(ready) != 0 || len(missing) != 3 {
		t.Fatalf("when local not installed: ready=%d missing=%d", len(ready), len(missing))
	}
}

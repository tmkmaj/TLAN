package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/private-radminlan/lanmesh/internal/config"
	"github.com/private-radminlan/lanmesh/internal/filelock"
	"github.com/private-radminlan/lanmesh/internal/frpauth"
)

func TestAdminListenerDisabled(t *testing.T) {
	listener, secure, err := adminListener(config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if listener != nil {
		t.Fatalf("disabled admin listener = %v", listener)
	}
	if secure {
		t.Fatal("disabled admin listener reported TLS")
	}
}

func TestAdminListenerRequiresPairedTLSFiles(t *testing.T) {
	cfg := config.Config{}
	cfg.Server.AdminListen = "127.0.0.1:0"
	cfg.Server.AdminTLSCert = "admin.crt"
	if _, _, err := adminListener(cfg); err == nil || !strings.Contains(err.Error(), "must be set together") {
		t.Fatalf("unpaired admin TLS error = %v", err)
	}
}

func TestAdminListenerLoopbackPlaintext(t *testing.T) {
	cfg := config.Config{}
	cfg.Server.AdminListen = "127.0.0.1:0"
	listener, secure, err := adminListener(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if secure {
		t.Fatal("plaintext admin listener reported TLS")
	}
	if !isLoopbackAddress(listener.Addr().String()) {
		t.Fatalf("listener address %q is not loopback", listener.Addr())
	}
}

func TestIsLoopbackAddress(t *testing.T) {
	tests := []struct {
		address string
		want    bool
	}{
		{"127.0.0.1:8081", true},
		{"[::1]:8081", true},
		{"localhost:8081", true},
		{"10.10.0.20:8081", false},
		{":8081", false},
		{"not-an-address", false},
	}
	for _, test := range tests {
		if got := isLoopbackAddress(test.address); got != test.want {
			t.Errorf("isLoopbackAddress(%q) = %v, want %v", test.address, got, test.want)
		}
	}
}
func TestAdminListenerRequiresInsecureOptIn(t *testing.T) {
	cfg := config.Config{}
	cfg.Server.AdminListen = "0.0.0.0:0"
	if _, _, err := adminListener(cfg); err == nil || !strings.Contains(err.Error(), "admin_allow_insecure_http") {
		t.Fatalf("non-loopback plaintext error = %v", err)
	}
}

func TestAdminListenerAllowsExplicitInsecureOptIn(t *testing.T) {
	cfg := config.Config{}
	cfg.Server.AdminListen = "0.0.0.0:0"
	cfg.Server.AdminAllowInsecureHTTP = true
	listener, secure, err := adminListener(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if secure {
		t.Fatal("explicit plaintext listener reported TLS")
	}
}
func TestAdminListenerReportsAddressInUse(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	cfg := config.Config{}
	cfg.Server.AdminListen = blocker.Addr().String()
	if _, _, err := adminListener(cfg); err == nil || !strings.Contains(err.Error(), "listen for admin console") {
		t.Fatalf("address-in-use error = %v", err)
	}
}

func TestOpenServerStoresSecondInstanceLeavesDiskUntouched(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	leasePath := filepath.Join(dirA, "frp-leases.json")

	cfgA := config.Config{
		Storage: config.StorageConfig{DataDir: dirA},
		FRP: config.FRPConfig{
			Mode:           frpauth.ModeManaged,
			ServerID:       "frps-test-1",
			CoreVersion:    "0.71.1",
			LeaseStateFile: leasePath,
			AllowedPorts:   config.FRPPortList("30000-30099"),
		},
	}
	storeA, frpA, err := openServerStores(cfgA)
	if err != nil {
		t.Fatalf("openServerStores A: %v", err)
	}
	defer storeA.Close()
	defer frpA.Close()

	if _, err := storeA.EnsurePrivateNetwork("TestNet", "join-code-1234", "10.240.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if _, err := frpA.Issue("net-a", "dev-a", "frps-test-1", []frpauth.Rule{
		{ID: "r1", ProxyName: "tlan_r1", Type: "tcp", RemotePort: 30001, BindPort: 8080},
	}); err != nil {
		t.Fatal(err)
	}
	leaseBefore, err := os.ReadFile(leasePath)
	if err != nil {
		t.Fatal(err)
	}
	stateBefore, err := os.ReadFile(cfgA.StateFile())
	if err != nil {
		t.Fatal(err)
	}

	// Instance B with same data_dir and narrower FRP allowed_ports fails on state.json.lock immediately.
	cfgBSameDir := cfgA
	cfgBSameDir.FRP.AllowedPorts = config.FRPPortList("30050-30099")
	if _, _, err := openServerStores(cfgBSameDir); !errors.Is(err, filelock.ErrLocked) {
		t.Fatalf("second openServerStores (same dir) = %v, want filelock.ErrLocked", err)
	}

	// Instance C with separate data_dir but same frp.lease_state_file and narrower allowed_ports
	// must fail on frp-leases.json.lock BEFORE reconciling/revoking active leases!
	cfgBSharedFRP := cfgA
	cfgBSharedFRP.Storage.DataDir = dirB
	cfgBSharedFRP.FRP.AllowedPorts = config.FRPPortList("30050-30099")
	if _, _, err := openServerStores(cfgBSharedFRP); !errors.Is(err, filelock.ErrLocked) {
		t.Fatalf("second openServerStores (shared frp) = %v, want filelock.ErrLocked", err)
	}

	leaseAfter, err := os.ReadFile(leasePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(leaseBefore, leaseAfter) {
		t.Fatalf("rejected second server modified frp-leases.json:\nbefore=%s\nafter=%s", leaseBefore, leaseAfter)
	}
	stateAfter, err := os.ReadFile(cfgA.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stateBefore, stateAfter) {
		t.Fatalf("rejected second server modified state.json")
	}
}

package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
)

func TestFailedPersistRollsBackMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.CreateNetwork("first", "a valid password", "10.240.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	store.path = filepath.Join(path, "cannot-exist.json")
	if _, err = store.CreateNetwork("must not commit", "a valid password", "10.241.0.0/24"); err == nil {
		t.Fatal("expected persistence failure")
	}
	if len(store.ListNetworks()) != 1 {
		t.Fatal("failed disk write was committed in memory")
	}
	store.path = path
	key := "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	_, _, err = store.RegisterDevice(core.RegisterDeviceRequest{DeviceID: "test-device", WireGuardPublicKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.JoinRegisteredNetwork(core.NetworkID(first.ID), "member", "a valid password", "test-device"); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.NetworkMembershipExists(core.NetworkID(first.ID), "test-device") {
		t.Fatal("state was not persisted after rollback")
	}
}

func TestFRPPortRangeDefaultsAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if store.HasFRPPortRange() {
		t.Fatal("expected unset custom FRP port range by default")
	}
	got := store.FRPPortRange()
	if got != (PortRange{Start: 60000, End: 61000}) {
		t.Fatalf("default FRPPortRange = %+v, want 60000-61000", got)
	}
	if _, err := store.SetFRPPortRange(70000, 70001); err == nil {
		t.Fatal("expected invalid port range rejection")
	}
	if _, err := store.SetFRPPortRange(50010, 50000); err == nil {
		t.Fatal("expected reversed port range rejection")
	}
	saved, err := store.SetFRPPortRange(60100, 60200)
	if err != nil || saved != (PortRange{Start: 60100, End: 60200}) {
		t.Fatalf("SetFRPPortRange = %+v, err=%v", saved, err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.HasFRPPortRange() || reopened.FRPPortRange() != saved {
		t.Fatalf("reopened FRPPortRange = %+v (has=%v), want %+v", reopened.FRPPortRange(), reopened.HasFRPPortRange(), saved)
	}
}

func TestEnrollPrivateRotatesRandomTokenOnRevokeAndReenroll(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := store.EnsurePrivateNetwork("friends", "friends-code", "10.243.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	req := core.RegisterDeviceRequest{
		DeviceID:           "dev-token-rotate",
		WireGuardPublicKey: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	_, _, firstToken, err := store.EnrollPrivate(req, "friends-code")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.AuthenticateMember(firstToken); !ok {
		t.Fatal("first token should authenticate")
	}
	if err := store.RevokeMemberCredentials(n.ID, req.DeviceID.String()); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.AuthenticateMember(firstToken); ok {
		t.Fatal("revoked token must be rejected")
	}
	_, _, secondToken, err := store.EnrollPrivate(req, "friends-code")
	if err != nil {
		t.Fatal(err)
	}
	if secondToken == firstToken {
		t.Fatal("re-enrolling issued identical token; revoked token would resurrect")
	}
	if _, ok := store.AuthenticateMember(firstToken); ok {
		t.Fatal("old revoked token must remain rejected after re-enrollment")
	}
	if _, ok := store.AuthenticateMember(secondToken); !ok {
		t.Fatal("newly issued token should authenticate")
	}
}

func TestEnrollPrivateWithAuthRejectsUnauthorizedExistingIdentity(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := store.EnsurePrivateNetwork("friends", "friends-code", "10.243.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	req := core.RegisterDeviceRequest{
		DeviceID:           "dev-auth-gate",
		WireGuardPublicKey: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		DisplayName:        "OriginalName",
	}
	if _, _, _, err := store.EnrollPrivateWithAuth(req, "friends-code", false); err != nil {
		t.Fatalf("initial enroll failed: %v", err)
	}
	if err := store.RevokeMemberCredentials(n.ID, req.DeviceID.String()); err != nil {
		t.Fatal(err)
	}
	hijack := req
	hijack.DisplayName = "AttackerName"
	if _, _, _, err := store.EnrollPrivateWithAuth(hijack, "friends-code", false); err != ErrConflict {
		t.Fatalf("unauthorized re-enroll err = %v, want ErrConflict", err)
	}
	devices, err := store.ListDevices(n.ID)
	if err != nil || len(devices) != 1 || devices[0].Name != "OriginalName" {
		t.Fatalf("device state mutated on rejected re-enroll: %+v err=%v", devices, err)
	}
	if store.HasActivePrivateMemberCredential(req.DeviceID) {
		t.Fatal("rejected re-enroll issued an active credential")
	}
}

func TestHeartbeatAndUnchangedCandidatesThrottleDiskWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	n, err := store.EnsurePrivateNetwork("friends", "friends-code", "10.243.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = store.EnrollPrivate(core.RegisterDeviceRequest{
		DeviceID:           "dev-throttle",
		WireGuardPublicKey: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}, "friends-code")
	if err != nil {
		t.Fatal(err)
	}
	// First heartbeat transitions online and persists.
	if _, err := store.Heartbeat("dev-throttle"); err != nil {
		t.Fatal(err)
	}
	cands := []core.Candidate{{Kind: core.CandidateHost, Transport: core.TransportUDP, Address: "198.51.100.20:4000"}}
	if _, err := store.SetCandidates(core.NetworkID(n.ID), "dev-throttle", cands); err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure clock moves past filesystem timestamp granularity if needed, without writing.
	time.Sleep(20 * time.Millisecond)
	if _, err := store.Heartbeat("dev-throttle"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetCandidates(core.NetworkID(n.ID), "dev-throttle", cands); err != nil {
		t.Fatal(err)
	}
	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Fatalf("expected steady heartbeat and unchanged candidates not to rewrite %s", path)
	}

	// Reject oversized or control-character client versions.
	if err := store.SetClientVersion("dev-throttle", strings.Repeat("1", 100)); err != nil {
		t.Fatal(err)
	}
	if err := store.SetClientVersion("dev-throttle", "1.0.0\nbad"); err != nil {
		t.Fatal(err)
	}
	if v, ok := store.ClientVersion("dev-throttle"); !ok || v != "" {
		t.Fatalf("invalid client version persisted: %q", v)
	}
}

func TestSetClientVersionThrottlesPersistWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsurePrivateNetwork("friends", "friends-code", "10.243.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.EnrollPrivate(core.RegisterDeviceRequest{
		DeviceID:           "dev-version",
		WireGuardPublicKey: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}, "friends-code"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetClientVersion("dev-version", "v1.2.0"); err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	for i := 0; i < 20; i++ {
		if err := store.SetClientVersion("dev-version", fmt.Sprintf("v1.2.%d", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Fatal("version churn rewrote the state file inside the throttle window")
	}
	if version, ok := store.ClientVersion("dev-version"); !ok || version != "v1.2.20" {
		t.Fatalf("in-memory version = %q, want the latest report", version)
	}
	store.mu.Lock()
	store.lastVersionPersist["dev-version"] = time.Now().Add(-2 * clientVersionPersistInterval)
	store.mu.Unlock()
	if err := store.SetClientVersion("dev-version", "v1.3.0"); err != nil {
		t.Fatal(err)
	}
	infoLater, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if infoLater.ModTime().Equal(infoAfter.ModTime()) {
		t.Fatal("version change after the throttle window was not persisted")
	}
}

func TestOpenRecoversFromBackupWhenStateCorrupted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.CreateNetwork("primary", "a valid password", "10.240.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	// Second mutation writes .bak with previous committed state ("primary").
	if _, err := store.CreateNetwork("secondary", "a valid password", "10.241.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatalf("expected backup state file %s.bak: %v", path, err)
	}
	// Truncate main state.json to simulate power loss.
	if err := os.WriteFile(path, []byte(`{"networks":`), 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := Open(path)
	if err != nil {
		t.Fatalf("expected Open to recover from .bak, got error: %v", err)
	}
	if len(recovered.ListNetworks()) == 0 || recovered.ListNetworks()[0].ID != first.ID {
		t.Fatalf("recovered networks = %+v, want %s", recovered.ListNetworks(), first.ID)
	}
}

func TestMissingPrimaryFallsBackToBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	netSummary, err := s.EnsurePrivateNetwork("n", "join-code-123", "10.9.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	_, _, token, err := s.EnrollPrivate(core.RegisterDeviceRequest{
		DeviceID:           "dev-recover-1",
		WireGuardPublicKey: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		DisplayName:        "Alice",
	}, "join-code-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetServerDisplay("alias", "x"); err != nil {
		t.Fatal(err) // Writes .bak containing network + device + credential
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err) // Simulate crash between rename/delete and primary rewrite
	}
	got, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ListNetworks()) == 0 || got.ListNetworks()[0].ID != netSummary.ID {
		t.Fatalf("missing primary ignored .bak: networks=%+v", got.ListNetworks())
	}
	devices, err := got.ListDevices(netSummary.ID)
	if err != nil || len(devices) != 1 || devices[0].ID != "dev-recover-1" {
		t.Fatalf("missing primary lost devices: devices=%+v err=%v", devices, err)
	}
	if _, ok := got.AuthenticateMember(token); !ok {
		t.Fatal("missing primary lost member credential from .bak")
	}
	// Primary file must be restored on disk and subsequent writes must not clobber state.
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected restored primary file at %s: %v", path, err)
	}
	if _, err := got.SetServerDisplay("alias", "y"); err != nil {
		t.Fatal(err)
	}
	if _, err := got.SetServerDisplay("alias", "z"); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.AuthenticateMember(token); !ok {
		t.Fatal("subsequent writes after recovery lost original credential")
	}
}

func TestMissingPrimaryWithCorruptBackupFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	badBak := []byte(`{"networks":`)
	if err := os.WriteFile(path+".bak", badBak, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("expected error when primary is missing and .bak is corrupt")
	}
	afterBak, err := os.ReadFile(path + ".bak")
	if err != nil || string(afterBak) != string(badBak) {
		t.Fatalf("corrupt .bak was unexpectedly modified: %q err=%v", afterBak, err)
	}
}

func TestBackupRecoveryCrashWindowDoesNotOverwriteBackup(t *testing.T) {
	for _, mode := range []string{"missing_primary", "corrupt_primary"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			netSummary, err := s.EnsurePrivateNetwork("n", "join-code-123", "10.9.0.0/24")
			if err != nil {
				t.Fatal(err)
			}
			_, _, token, err := s.EnrollPrivate(core.RegisterDeviceRequest{
				DeviceID:           "dev-crash-1",
				WireGuardPublicKey: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			}, "join-code-123")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.SetServerDisplay("alias", "prod"); err != nil {
				t.Fatal(err)
			}
			bakBefore, err := os.ReadFile(path + ".bak")
			if err != nil {
				t.Fatal(err)
			}

			if mode == "missing_primary" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			// Simulate write failure (disk full / read-only dir) during recovery rewrite.
			origWrite := writeStateFile
			writeStateFile = func(target string, contents []byte) error {
				if target == path+".bak" {
					t.Errorf("recovery attempted to overwrite .bak before primary succeeded")
				}
				return os.ErrPermission
			}
			_, openErr := Open(path)
			writeStateFile = origWrite
			if openErr == nil {
				t.Fatal("expected recovery Open to fail when primary write fails")
			}

			bakAfterFailure, err := os.ReadFile(path + ".bak")
			if err != nil {
				t.Fatal(err)
			}
			if string(bakAfterFailure) != string(bakBefore) {
				t.Fatal(".bak was altered when recovery write failed")
			}

			// Once writes succeed again, recovery must succeed completely from untouched .bak.
			recovered, err := Open(path)
			if err != nil {
				t.Fatalf("recovery after transient failure failed: %v", err)
			}
			if len(recovered.ListNetworks()) != 1 || recovered.ListNetworks()[0].ID != netSummary.ID {
				t.Fatalf("recovered networks = %+v", recovered.ListNetworks())
			}
			if _, ok := recovered.AuthenticateMember(token); !ok {
				t.Fatal("recovered store missing original member credential")
			}
		})
	}
}

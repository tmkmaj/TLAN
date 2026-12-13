package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/private-radminlan/lanmesh/internal/filelock"
)

func TestStoreAcquireProcessLockPreventsConcurrentWriters(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	first, err := Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AcquireProcessLock(); err != nil {
		t.Fatalf("first AcquireProcessLock: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })

	second, err := Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.AcquireProcessLock(); !errors.Is(err, filelock.ErrLocked) {
		_ = second.Close()
		t.Fatalf("second AcquireProcessLock = %v, want filelock.ErrLocked", err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := second.AcquireProcessLock(); err != nil {
		t.Fatalf("second AcquireProcessLock after first Close: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestOpenLockedRejectedSecondInstanceLeavesFilesUntouched(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	first, err := OpenLocked(statePath)
	if err != nil {
		t.Fatalf("first OpenLocked: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })
	if _, err := first.CreateNetwork("net-1", "a valid password", "10.240.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.CreateNetwork("net-2", "a valid password", "10.241.0.0/24"); err != nil {
		t.Fatal(err)
	}
	bakBefore, err := os.ReadFile(statePath + ".bak")
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt primary while first instance still owns the lock.
	corruptBytes := []byte(`{"networks":`)
	if err := os.WriteFile(statePath, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocked(statePath); !errors.Is(err, filelock.ErrLocked) {
		t.Fatalf("second OpenLocked = %v, want filelock.ErrLocked", err)
	}
	primaryAfter, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(primaryAfter, corruptBytes) {
		t.Fatal("rejected second instance modified state.json before acquiring lock")
	}
	bakAfter, err := os.ReadFile(statePath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bakAfter, bakBefore) {
		t.Fatal("rejected second instance modified state.json.bak before acquiring lock")
	}
	if matches, _ := filepath.Glob(statePath + ".corrupt.*"); len(matches) != 0 {
		t.Fatalf("rejected second instance created corrupt backup: %v", matches)
	}

	// Missing primary while first instance holds the lock must also stay untouched.
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocked(statePath); !errors.Is(err, filelock.ErrLocked) {
		t.Fatalf("second OpenLocked with missing primary = %v, want filelock.ErrLocked", err)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected second instance recreated missing primary: err=%v", err)
	}
}

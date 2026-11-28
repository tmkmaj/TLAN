package storage

import (
	"errors"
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

//go:build windows

package main

import (
	"testing"

	"github.com/lxn/win"
)

func TestDragSnapshotFailureLatchesUntilNextSizeMove(t *testing.T) {
	d := &desktop{}
	// A stale HWND makes GetClientRect fail cleanly without needing a live UI window.
	d.enterDragSnapshot(win.HWND(0xdeadbeef))
	if !d.dragSnapFailed {
		t.Fatal("snapshot failure did not latch")
	}
	if d.canEnterDragSnapshot() {
		t.Fatal("snapshot retry allowed after failure")
	}
	// WM_ENTERSIZEMOVE resets the latch for the next gesture.
	d.dragSnapFailed = false
	if !d.canEnterDragSnapshot() {
		t.Fatal("snapshot retry blocked after latch cleared")
	}
}

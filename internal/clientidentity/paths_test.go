package clientidentity

import (
	"path/filepath"
	"testing"
)

func TestConfigDirMatchesDefaultPathParent(t *testing.T) {
	dir, err := ConfigDir()
	if err != nil {
		t.Fatalf("ConfigDir: %v", err)
	}
	if dir == "" {
		t.Fatal("ConfigDir returned empty path")
	}
	identityPath, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath: %v", err)
	}
	if got := filepath.Dir(identityPath); got != dir {
		t.Fatalf("ConfigDir() = %q, want parent of DefaultPath %q", dir, got)
	}
}

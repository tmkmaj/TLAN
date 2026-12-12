package core

import (
	"strings"
	"testing"
	"time"
)

func TestClientReleaseValidate(t *testing.T) {
	rel := ClientRelease{
		Version:     "1.5.0",
		Platform:    ReleasePlatformWindowsAMD64,
		Kind:        ReleaseKindInstaller,
		Filename:    "TLAN-Setup-1.5.0.exe",
		Size:        1024,
		SHA256:      strings.Repeat("b", 64),
		PublishedAt: time.Now().UTC(),
	}
	if err := rel.Validate(); err != nil {
		t.Fatalf("expected valid release, got %v", err)
	}

	for _, badName := range []string{"", "../TLAN.exe", "sub/TLAN.exe", `sub\TLAN.exe`, ".hidden"} {
		bad := rel
		bad.Filename = badName
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected filename %q to be rejected", badName)
		}
	}

	badKind := rel
	badKind.Kind = "zip"
	if err := badKind.Validate(); err == nil {
		t.Fatal("expected unsupported release kind to be rejected")
	}

	badPlatform := rel
	badPlatform.Platform = "../windows"
	if err := badPlatform.Validate(); err == nil {
		t.Fatal("expected invalid platform to be rejected")
	}
}

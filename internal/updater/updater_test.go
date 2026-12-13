package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestCheckUpdateVersionComparisonAndVersionGateExemption(t *testing.T) {
	cases := []struct {
		name             string
		currentVersion   string
		serverHeader     string
		resp             core.ClientReleaseResponse
		wantAvailable    bool
		wantUpdateNeeded bool
		wantOutdated     bool
		wantDownloadPath string
	}{
		{
			name:           "outdated minor with matching release",
			currentVersion: "1.4.1",
			serverHeader:   "1.5.0",
			resp: core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0",
				Release: &core.ClientRelease{
					Version:  "1.5.0",
					Platform: core.ReleasePlatformWindowsAMD64,
					Kind:     core.ReleaseKindInstaller,
					Filename: "TLAN-Setup-v1.5.0.exe",
				},
				DownloadPath: "/api/v1/client/download?platform=windows-amd64",
			},
			wantAvailable:    true,
			wantUpdateNeeded: true,
			wantOutdated:     true,
			wantDownloadPath: "/api/v1/client/download?platform=windows-amd64",
		},
		{
			name:           "newer patch same minor not outdated",
			currentVersion: "1.5.0",
			serverHeader:   "1.5.0",
			resp: core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0",
				Release: &core.ClientRelease{
					Version:  "1.5.1",
					Platform: core.ReleasePlatformWindowsAMD64,
					Kind:     core.ReleaseKindExe,
					Filename: "TLAN.exe",
				},
			},
			wantAvailable:    true,
			wantUpdateNeeded: true,
			wantOutdated:     false,
			wantDownloadPath: "/api/v1/client/download?platform=windows-amd64",
		},
		{
			name:           "up to date",
			currentVersion: "v1.5.0",
			serverHeader:   "1.5.0",
			resp: core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0",
				Release: &core.ClientRelease{
					Version:  "1.5.0",
					Platform: core.ReleasePlatformWindowsAMD64,
					Kind:     core.ReleaseKindInstaller,
					Filename: "TLAN-Setup.exe",
				},
			},
			wantAvailable:    true,
			wantUpdateNeeded: false,
			wantOutdated:     false,
			wantDownloadPath: "/api/v1/client/download?platform=windows-amd64",
		},
		{
			name:           "client newer than server release no downgrade",
			currentVersion: "1.6.0",
			serverHeader:   "1.5.0",
			resp: core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0",
				Release: &core.ClientRelease{
					Version:  "1.5.0",
					Platform: core.ReleasePlatformWindowsAMD64,
					Kind:     core.ReleaseKindInstaller,
					Filename: "TLAN-Setup.exe",
				},
			},
			wantAvailable:    true,
			wantUpdateNeeded: false,
			wantOutdated:     false,
			wantDownloadPath: "/api/v1/client/download?platform=windows-amd64",
		},
		{
			name:           "1.5.0-beta-1 client upgrades to 1.5.0-beta-2 release",
			currentVersion: "1.5.0-beta-1",
			serverHeader:   "1.5.0-beta-2",
			resp: core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0-beta-2",
				Release: &core.ClientRelease{
					Version:  "1.5.0-beta-2",
					Platform: core.ReleasePlatformWindowsAMD64,
					Kind:     core.ReleaseKindInstaller,
					Filename: "TLAN-Setup-v1.5.0-beta-2-windows-amd64.exe",
				},
			},
			wantAvailable:    true,
			wantUpdateNeeded: true,
			wantOutdated:     false,
			wantDownloadPath: "/api/v1/client/download?platform=windows-amd64",
		},
		{
			name:           "1.5.0-beta-2 client up to date with 1.5.0-beta-2 release",
			currentVersion: "v1.5.0-beta-2",
			serverHeader:   "1.5.0-beta-2",
			resp: core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0-beta-2",
				Release: &core.ClientRelease{
					Version:  "1.5.0-beta-2",
					Platform: core.ReleasePlatformWindowsAMD64,
					Kind:     core.ReleaseKindInstaller,
					Filename: "TLAN-Setup-v1.5.0-beta-2-windows-amd64.exe",
				},
			},
			wantAvailable:    true,
			wantUpdateNeeded: false,
			wantOutdated:     false,
			wantDownloadPath: "/api/v1/client/download?platform=windows-amd64",
		},
		{
			name:           "1.5.0-beta-2 client upgrades to stable 1.5.0 release",
			currentVersion: "1.5.0-beta-2",
			serverHeader:   "1.5.0",
			resp: core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0",
				Release: &core.ClientRelease{
					Version:  "1.5.0",
					Platform: core.ReleasePlatformWindowsAMD64,
					Kind:     core.ReleaseKindInstaller,
					Filename: "TLAN-Setup-v1.5.0-windows-amd64.exe",
				},
			},
			wantAvailable:    true,
			wantUpdateNeeded: true,
			wantOutdated:     false,
			wantDownloadPath: "/api/v1/client/download?platform=windows-amd64",
		},
		{
			name:           "outdated client when no release uploaded yet",
			currentVersion: "1.4.0",
			serverHeader:   "2.0.0",
			resp: core.ClientReleaseResponse{
				Available:        false,
				ServerVersion:    "2.0.0",
				MinClientVersion: "2.0.0",
			},
			wantAvailable:    false,
			wantUpdateNeeded: false,
			wantOutdated:     true,
			wantDownloadPath: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPlatform string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/client/release" {
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				gotPlatform = r.URL.Query().Get("platform")
				// Verify version-gate exemption even when X-Server-Version differs drastically.
				w.Header().Set("X-Server-Version", tc.serverHeader)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tc.resp)
			}))
			defer srv.Close()

			api := clientapi.New(srv.URL, "")
			api.AgentVersion = tc.currentVersion

			got, err := CheckUpdate(api, tc.currentVersion)
			if err != nil {
				t.Fatalf("CheckUpdate returned error: %v", err)
			}
			if gotPlatform != core.ReleasePlatformWindowsAMD64 {
				t.Fatalf("platform query = %q, want %q", gotPlatform, core.ReleasePlatformWindowsAMD64)
			}
			if got.Available != tc.wantAvailable {
				t.Fatalf("Available = %v, want %v", got.Available, tc.wantAvailable)
			}
			if got.UpdateNeeded != tc.wantUpdateNeeded {
				t.Fatalf("UpdateNeeded = %v, want %v", got.UpdateNeeded, tc.wantUpdateNeeded)
			}
			if got.Outdated != tc.wantOutdated {
				t.Fatalf("Outdated = %v, want %v", got.Outdated, tc.wantOutdated)
			}
			if got.DownloadPath != tc.wantDownloadPath {
				t.Fatalf("DownloadPath = %q, want %q", got.DownloadPath, tc.wantDownloadPath)
			}
		})
	}
}

func TestDownloadReleaseSuccessProgressAndCleanup(t *testing.T) {
	payload := bytes.Repeat([]byte("TLAN-v1.5.0-RELEASE-PAYLOAD-"), 4096)
	wantHash := sha256Hex(payload)

	isolatedTmp := t.TempDir()
	t.Setenv("TEMP", isolatedTmp)
	t.Setenv("TMP", isolatedTmp)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/client/download" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("platform") != core.ReleasePlatformWindowsAMD64 {
			http.Error(w, "wrong platform", http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Server-Version", "9.9.0")
		w.Header().Set("X-Content-SHA256", wantHash)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	api := clientapi.New(srv.URL, "")
	api.AgentVersion = "1.4.1"

	rel := core.ClientRelease{
		Version:  "1.5.0",
		Platform: core.ReleasePlatformWindowsAMD64,
		Kind:     core.ReleaseKindExe,
		Filename: "TLAN.exe",
		Size:     int64(len(payload)),
		SHA256:   wantHash,
	}

	var progressCalls int
	var lastWritten, lastTotal int64
	localPath, cleanup, err := DownloadRelease(context.Background(), api, rel, func(written, total int64) {
		if written < lastWritten {
			t.Errorf("progress went backwards: %d < %d", written, lastWritten)
		}
		progressCalls++
		lastWritten = written
		lastTotal = total
	})
	if err != nil {
		t.Fatalf("DownloadRelease failed: %v", err)
	}
	if cleanup == nil {
		t.Fatal("expected non-nil cleanup function")
	}
	if progressCalls == 0 {
		t.Fatal("expected onProgress callback to be invoked")
	}
	if lastWritten != int64(len(payload)) || lastTotal != int64(len(payload)) {
		t.Fatalf("final progress = (%d, %d), want (%d, %d)", lastWritten, lastTotal, len(payload), len(payload))
	}
	if filepath.Base(localPath) != "TLAN.exe" {
		t.Fatalf("localPath basename = %q, want TLAN.exe", filepath.Base(localPath))
	}
	if !strings.HasPrefix(filepath.Base(filepath.Dir(localPath)), "tlan-update-") {
		t.Fatalf("expected temp dir prefix tlan-update-, got %q", localPath)
	}
	if _, err := os.Stat(localPath + ".part"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .part file to be renamed away, stat err = %v", err)
	}
	gotBytes, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("downloaded payload content mismatch")
	}

	tempDir := filepath.Dir(localPath)
	cleanup()
	if _, err := os.Stat(tempDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected cleanup to delete %s, stat err = %v", tempDir, err)
	}
}

func TestDownloadReleaseSHA256MismatchFailsClosedAndCleansUp(t *testing.T) {
	payload := []byte("corrupted-release-bytes-1234567890")
	wrongHash := sha256Hex([]byte("expected-different-bytes-1234567890"))

	isolatedTmp := t.TempDir()
	t.Setenv("TEMP", isolatedTmp)
	t.Setenv("TMP", isolatedTmp)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Intentionally omit X-Content-SHA256 so updater's own SHA-256 check catches it.
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	api := clientapi.New(srv.URL, "")
	rel := core.ClientRelease{
		Version:  "1.5.0",
		Platform: core.ReleasePlatformWindowsAMD64,
		Kind:     core.ReleaseKindInstaller,
		Filename: "TLAN-Setup.exe",
		Size:     int64(len(payload)),
		SHA256:   wrongHash,
	}

	localPath, cleanup, err := DownloadRelease(context.Background(), api, rel, nil)
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("DownloadRelease err = %v, want ErrHashMismatch", err)
	}
	if localPath != "" || cleanup != nil {
		t.Fatalf("expected empty path and nil cleanup on error, got (%q, %v)", localPath, cleanup != nil)
	}

	entries, readErr := os.ReadDir(isolatedTmp)
	if readErr != nil {
		t.Fatalf("read isolated temp dir: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("expected temp dir to be cleaned up after hash mismatch, found %d entries", len(entries))
	}
}

func TestDownloadReleaseSizeMismatchFailsClosedAndCleansUp(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     []byte
		wantSize int64
	}{
		{name: "truncated body", body: []byte("short"), wantSize: 32},
		{name: "oversized body", body: bytes.Repeat([]byte("A"), 64), wantSize: 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedTmp := t.TempDir()
			t.Setenv("TEMP", isolatedTmp)
			t.Setenv("TMP", isolatedTmp)

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()

			api := clientapi.New(srv.URL, "")
			rel := core.ClientRelease{
				Version:  "1.5.0",
				Platform: core.ReleasePlatformWindowsAMD64,
				Kind:     core.ReleaseKindExe,
				Filename: "TLAN.exe",
				Size:     tc.wantSize,
				SHA256:   sha256Hex(tc.body),
			}

			localPath, cleanup, err := DownloadRelease(context.Background(), api, rel, nil)
			if !errors.Is(err, ErrSizeMismatch) {
				t.Fatalf("DownloadRelease err = %v, want ErrSizeMismatch", err)
			}
			if localPath != "" || cleanup != nil {
				t.Fatalf("expected empty result on size mismatch")
			}
			entries, err := os.ReadDir(isolatedTmp)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("expected temp dir cleanup, found %d leftovers", len(entries))
			}
		})
	}
}

func TestDownloadReleaseRejectsInvalidMetadata(t *testing.T) {
	api := clientapi.New("http://127.0.0.1:1", "")
	rel := core.ClientRelease{
		Version:  "1.5.0",
		Platform: core.ReleasePlatformWindowsAMD64,
		Kind:     core.ReleaseKindExe,
		Filename: "../evil.exe",
		Size:     10,
		SHA256:   sha256Hex([]byte("0123456789")),
	}
	if _, _, err := DownloadRelease(context.Background(), api, rel, nil); !errors.Is(err, ErrInvalidRelease) {
		t.Fatalf("expected ErrInvalidRelease for traversal filename, got %v", err)
	}
}

func TestBuildInstallerAndPortableArgs(t *testing.T) {
	gotInst := BuildInstallerArgs(`C:\Program Files\TLAN\`, 4321)
	wantInst := []string{
		"--silent-update",
		"--install-dir", filepath.Clean(`C:\Program Files\TLAN\`),
		"--wait-pid", "4321",
		"--launch-after",
	}
	if !reflect.DeepEqual(gotInst, wantInst) {
		t.Fatalf("BuildInstallerArgs = %#v, want %#v", gotInst, wantInst)
	}

	gotPort := BuildPortableRestartArgs(4321)
	wantPort := []string{"--wait-pid", "4321"}
	if !reflect.DeepEqual(gotPort, wantPort) {
		t.Fatalf("BuildPortableRestartArgs = %#v, want %#v", gotPort, wantPort)
	}
}

func TestCleanupStaleOldBinary(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "TLAN.exe")
	old := exe + ".old"
	if err := os.WriteFile(old, []byte("stale-binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CleanupStaleOldBinary(exe); err != nil {
		t.Fatalf("CleanupStaleOldBinary failed: %v", err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be deleted, stat err = %v", old, err)
	}
	// Calling again when .old does not exist should be a no-op.
	if err := CleanupStaleOldBinary(exe); err != nil {
		t.Fatalf("CleanupStaleOldBinary missing file should succeed, got: %v", err)
	}
}

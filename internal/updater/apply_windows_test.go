//go:build windows

package updater

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
)

func TestApplyUpdatePortableExeRenameReplaceAndLaunch(t *testing.T) {
	appDir := t.TempDir()
	dlDir := t.TempDir()

	currentExe := filepath.Join(appDir, "TLAN.exe")
	staleOld := currentExe + ".old"
	downloadedExe := filepath.Join(dlDir, "TLAN.exe")

	origBytes := []byte("ORIGINAL-TLAN-1.4.1-BINARY")
	newBytes := []byte("UPDATED-TLAN-1.5.0-BINARY-CONTENT")

	if err := os.WriteFile(currentExe, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleOld, []byte("STALE-1.3.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(downloadedExe, newBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	var events []string
	var launchedExe, launchedDir string
	var launchedArgs []string

	origLaunch := launchDetachedFn
	launchDetachedFn = func(exePath string, args []string, workDir string) error {
		events = append(events, "launch")
		launchedExe = exePath
		launchedArgs = append([]string(nil), args...)
		launchedDir = workDir
		return nil
	}
	t.Cleanup(func() { launchDetachedFn = origLaunch })

	err := ApplyUpdate(ApplyOptions{
		Release: core.ClientRelease{
			Version:  "1.5.0",
			Platform: core.ReleasePlatformWindowsAMD64,
			Kind:     core.ReleaseKindExe,
			Filename: "TLAN.exe",
			Size:     int64(len(newBytes)),
			SHA256:   sha256Hex(newBytes),
		},
		DownloadedPath: downloadedExe,
		CurrentExePath: currentExe,
		CurrentPID:     9876,
		ShutdownApp: func() {
			events = append(events, "shutdown")
		},
		ReleaseSingleInstance: func() {
			events = append(events, "release_mutex")
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate(exe) failed: %v", err)
	}

	wantEvents := []string{"shutdown", "release_mutex", "launch"}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("event order = %v, want %v", events, wantEvents)
	}

	gotExeBytes, err := os.ReadFile(currentExe)
	if err != nil {
		t.Fatalf("read replaced exe: %v", err)
	}
	if !bytes.Equal(gotExeBytes, newBytes) {
		t.Fatalf("replaced exe content = %q, want %q", gotExeBytes, newBytes)
	}

	gotOldBytes, err := os.ReadFile(staleOld)
	if err != nil {
		t.Fatalf("read .old backup: %v", err)
	}
	if !bytes.Equal(gotOldBytes, origBytes) {
		t.Fatalf(".old backup content = %q, want %q", gotOldBytes, origBytes)
	}

	if launchedExe != currentExe {
		t.Fatalf("launchedExe = %q, want %q", launchedExe, currentExe)
	}
	if launchedDir != appDir {
		t.Fatalf("launchedDir = %q, want %q", launchedDir, appDir)
	}
	wantArgs := []string{"--wait-pid", "9876"}
	if !reflect.DeepEqual(launchedArgs, wantArgs) {
		t.Fatalf("launchedArgs = %v, want %v", launchedArgs, wantArgs)
	}
}

func TestApplyUpdatePortableExeRollbackOnReplaceFailure(t *testing.T) {
	appDir := t.TempDir()
	dlDir := t.TempDir()

	currentExe := filepath.Join(appDir, "TLAN.exe")
	downloadedExe := filepath.Join(dlDir, "TLAN.exe")

	origBytes := []byte("ORIGINAL-TLAN-1.4.1-BINARY")
	newBytes := []byte("UPDATED-TLAN-1.5.0-BINARY")

	if err := os.WriteFile(currentExe, origBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(downloadedExe, newBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	origReplace := replaceFileFn
	origLaunch := launchDetachedFn
	replaceErr := errors.New("simulated MoveFileExW failure")
	replaceFileFn = func(_, _ string) error {
		return replaceErr
	}
	launched := false
	launchDetachedFn = func(_ string, _ []string, _ string) error {
		launched = true
		return nil
	}
	t.Cleanup(func() {
		replaceFileFn = origReplace
		launchDetachedFn = origLaunch
	})

	err := ApplyUpdate(ApplyOptions{
		Release: core.ClientRelease{
			Version:  "1.5.0",
			Platform: core.ReleasePlatformWindowsAMD64,
			Kind:     core.ReleaseKindExe,
			Filename: "TLAN.exe",
			Size:     int64(len(newBytes)),
			SHA256:   sha256Hex(newBytes),
		},
		DownloadedPath: downloadedExe,
		CurrentExePath: currentExe,
		CurrentPID:     1111,
	})
	if !errors.Is(err, replaceErr) {
		t.Fatalf("ApplyUpdate err = %v, want wrapped %v", err, replaceErr)
	}
	if launched {
		t.Fatal("should not launch binary after replace failure")
	}

	// Original binary must be intact after rollback.
	gotBytes, readErr := os.ReadFile(currentExe)
	if readErr != nil {
		t.Fatalf("read rolled-back exe: %v", readErr)
	}
	if !bytes.Equal(gotBytes, origBytes) {
		t.Fatalf("rolled-back exe = %q, want %q", gotBytes, origBytes)
	}
	if _, statErr := os.Stat(currentExe + ".old"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected .old to be restored back to exe, stat err = %v", statErr)
	}

	// Ensure staged .new-* temp file was removed.
	entries, err := os.ReadDir(appDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "TLAN.exe" {
		t.Fatalf("unexpected leftover files in appDir after rollback: %v", entries)
	}
}

func TestApplyUpdateInstallerLaunchesSilentUpdateWithExactArgs(t *testing.T) {
	appDir := t.TempDir()
	dlDir := t.TempDir()

	currentExe := filepath.Join(appDir, "TLAN.exe")
	installerPath := filepath.Join(dlDir, "TLAN-Setup-v1.5.0.exe")
	instBytes := []byte("VERIFIED-INSTALLER-PAYLOAD")

	if err := os.WriteFile(installerPath, instBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	var events []string
	var gotPath, gotDir string
	var gotArgs []string

	origLaunch := launchDetachedFn
	launchDetachedFn = func(exePath string, args []string, workDir string) error {
		events = append(events, "launch")
		gotPath = exePath
		gotArgs = append([]string(nil), args...)
		gotDir = workDir
		return nil
	}
	t.Cleanup(func() { launchDetachedFn = origLaunch })

	err := ApplyUpdate(ApplyOptions{
		Release: core.ClientRelease{
			Version:  "1.5.0",
			Platform: core.ReleasePlatformWindowsAMD64,
			Kind:     core.ReleaseKindInstaller,
			Filename: "TLAN-Setup-v1.5.0.exe",
			Size:     int64(len(instBytes)),
			SHA256:   sha256Hex(instBytes),
		},
		DownloadedPath: installerPath,
		CurrentExePath: currentExe,
		CurrentPID:     5566,
		ShutdownApp: func() {
			events = append(events, "shutdown")
		},
		ReleaseSingleInstance: func() {
			events = append(events, "release_mutex")
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate(installer) failed: %v", err)
	}

	wantEvents := []string{"shutdown", "release_mutex", "launch"}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("event order = %v, want %v", events, wantEvents)
	}
	if gotPath != installerPath {
		t.Fatalf("launched path = %q, want %q", gotPath, installerPath)
	}
	if gotDir != dlDir {
		t.Fatalf("launched workDir = %q, want %q", gotDir, dlDir)
	}
	wantArgs := []string{
		"--silent-update",
		"--install-dir", appDir,
		"--wait-pid", "5566",
		"--launch-after",
	}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("installer args = %#v, want %#v", gotArgs, wantArgs)
	}
}

func TestApplyUpdateRejectsCorruptedArtifactBeforeShutdown(t *testing.T) {
	dir := t.TempDir()
	installerPath := filepath.Join(dir, "TLAN-Setup.exe")
	if err := os.WriteFile(installerPath, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}

	shutdownCalled := false
	releaseCalled := false
	err := ApplyUpdate(ApplyOptions{
		Release: core.ClientRelease{
			Version:  "1.5.0",
			Platform: core.ReleasePlatformWindowsAMD64,
			Kind:     core.ReleaseKindInstaller,
			Filename: "TLAN-Setup.exe",
			Size:     int64(len("tampered")),
			SHA256:   sha256Hex([]byte("original")),
		},
		DownloadedPath:        installerPath,
		CurrentExePath:        filepath.Join(dir, "TLAN.exe"),
		ShutdownApp:           func() { shutdownCalled = true },
		ReleaseSingleInstance: func() { releaseCalled = true },
	})
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("ApplyUpdate err = %v, want ErrHashMismatch", err)
	}
	if shutdownCalled || releaseCalled {
		t.Fatalf("must fail before ShutdownApp (%v) or ReleaseSingleInstance (%v)", shutdownCalled, releaseCalled)
	}
}

func TestWaitForProcessExit(t *testing.T) {
	if err := WaitForProcessExit(0, time.Second); err != nil {
		t.Fatalf("WaitForProcessExit(0) = %v, want nil", err)
	}
	if err := WaitForProcessExit(os.Getpid(), time.Second); err == nil {
		t.Fatal("WaitForProcessExit(self) should return error")
	}

	// Helper subprocess that sleeps briefly then exits cleanly.
	cmd := exec.Command("cmd", "/C", "ping 127.0.0.1 -n 2 > nul")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start short-lived helper: %v", err)
	}
	pid := cmd.Process.Pid
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	// Immediate timeout should report ErrWaitTimeout while process is running.
	if err := WaitForProcessExit(pid, 10*time.Millisecond); err != nil && !errors.Is(err, ErrWaitTimeout) {
		t.Fatalf("WaitForProcessExit short timeout unexpected err: %v", err)
	}
	if err := WaitForProcessExit(pid, 5*time.Second); err != nil {
		t.Fatalf("WaitForProcessExit failed waiting for child exit: %v", err)
	}
	<-doneCh
}

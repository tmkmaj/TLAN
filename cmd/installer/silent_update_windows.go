//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/updater"
	"golang.org/x/sys/windows"
)

const defaultSilentWaitTimeout = 15 * time.Second

type installerCLIOptions struct {
	Uninstall    bool
	UICheck      bool
	UIPreview    string
	SilentUpdate bool
	InstallDir   string
	WaitPID      int
	LaunchAfter  bool
}

func parseInstallerFlags(args []string) (installerCLIOptions, error) {
	var opts installerCLIOptions
	fsFlags := flag.NewFlagSet("TLAN-Setup", flag.ContinueOnError)
	fsFlags.SetOutput(io.Discard)
	fsFlags.BoolVar(&opts.Uninstall, "uninstall", false, "uninstall TLAN")
	fsFlags.BoolVar(&opts.UICheck, "ui-check", false, "run hidden installer UI self-check")
	fsFlags.StringVar(&opts.UIPreview, "ui-preview", "", "preview installer UI (zh|en|ru|progress|done)")
	fsFlags.BoolVar(&opts.SilentUpdate, "silent-update", false, "run headless upgrade without GUI window")
	fsFlags.StringVar(&opts.InstallDir, "install-dir", "", "target install directory for silent update")
	fsFlags.IntVar(&opts.WaitPID, "wait-pid", 0, "wait for running TLAN.exe PID to exit before replacing files")
	fsFlags.BoolVar(&opts.LaunchAfter, "launch-after", false, "launch TLAN.exe after silent update completes")
	if err := fsFlags.Parse(args); err != nil {
		return opts, err
	}
	return opts, nil
}

type silentUpdateOptions struct {
	InstallDir  string
	WaitPID     int
	WaitTimeout time.Duration
	LaunchAfter bool
	LogPath     string
}

type silentUpdateDeps struct {
	detectExisting func() (existingInstall, bool)
	waitPID        func(pid int, timeout time.Duration) error
	stopRunning    func()
	payload        func() fs.FS
	selfExe        func() (string, error)
	writeRegistry  func(entry uninstallEntry) error
	launchExe      func(exePath, workDir string) error
}

func defaultSilentUpdateDeps() silentUpdateDeps {
	return silentUpdateDeps{
		detectExisting: func() (existingInstall, bool) {
			return detectExistingInstall()
		},
		waitPID:       updater.WaitForProcessExit,
		stopRunning:   stopRunningTLAN,
		payload:       payloadFS,
		selfExe:       os.Executable,
		writeRegistry: writeUninstallRegistry,
		launchExe:     launchDetachedTLAN,
	}
}

func defaultSilentUpdateLogPath() string {
	return filepath.Join(os.TempDir(), "tlan-silent-update.log")
}

func runSilentUpdate(opts silentUpdateOptions) error {
	return runSilentUpdateWithDeps(opts, defaultSilentUpdateDeps())
}

func runSilentUpdateWithDeps(opts silentUpdateOptions, deps silentUpdateDeps) error {
	err := executeSilentUpdate(opts, deps)
	if err != nil {
		logPath := strings.TrimSpace(opts.LogPath)
		if logPath == "" {
			logPath = defaultSilentUpdateLogPath()
		}
		writeSilentUpdateErrorLog(logPath, opts, err)
	}
	return err
}

func executeSilentUpdate(opts silentUpdateOptions, deps silentUpdateDeps) error {
	rawDir := strings.TrimSpace(opts.InstallDir)
	if rawDir == "" {
		if deps.detectExisting != nil {
			if existing, ok := deps.detectExisting(); ok && strings.TrimSpace(existing.Dir) != "" {
				rawDir = existing.Dir
			}
		}
		if rawDir == "" {
			rawDir = defaultInstallDir()
		}
	}
	targetDir, err := validateInstallDir(rawDir)
	if err != nil {
		return fmt.Errorf("validate install dir %q: %w", rawDir, err)
	}

	waitTimeout := opts.WaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = defaultSilentWaitTimeout
	}

	stoppedFallback := false
	stopOnce := func() {
		if !stoppedFallback && deps.stopRunning != nil {
			stoppedFallback = true
			deps.stopRunning()
		}
	}

	if opts.WaitPID > 0 && deps.waitPID != nil {
		if waitErr := deps.waitPID(opts.WaitPID, waitTimeout); waitErr != nil {
			stopOnce()
		}
	} else {
		stopOnce()
	}

	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("create install directory %s: %w", targetDir, err)
	}

	if deps.payload == nil {
		return errors.New("installer payload source is nil")
	}
	rootFS := deps.payload()
	extractedFiles, err := extractPayloadForSilentUpdate(rootFS, targetDir, stopOnce)
	if err != nil {
		return err
	}
	if extractedFiles == 0 {
		return errors.New("installer payload is empty")
	}

	if err := updateUninstallerCopy(targetDir, deps.selfExe, stopOnce); err != nil {
		return err
	}

	// Clean up any stale portable .old binary left next to TLAN.exe.
	_ = updater.CleanupStaleOldBinary(filepath.Join(targetDir, "TLAN.exe"))

	if deps.writeRegistry != nil {
		entry := buildUninstallEntry(targetDir)
		if err := deps.writeRegistry(entry); err != nil {
			return fmt.Errorf("update uninstall registry (DisplayVersion %s): %w", entry.DisplayVersion, err)
		}
	}

	if opts.LaunchAfter && deps.launchExe != nil {
		exePath := filepath.Join(targetDir, "TLAN.exe")
		if err := deps.launchExe(exePath, targetDir); err != nil {
			return fmt.Errorf("launch %s: %w", exePath, err)
		}
	}
	return nil
}

func extractPayloadForSilentUpdate(rootFS fs.FS, targetDir string, onLocked func()) (int, error) {
	if rootFS == nil {
		return 0, errors.New("installer payload is missing")
	}
	count := 0
	err := fs.WalkDir(rootFS, ".", func(relPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if relPath == "." {
			return nil
		}
		cleanRel := filepath.Clean(filepath.FromSlash(relPath))
		if cleanRel == "." || cleanRel == ".." || filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe payload entry path: %q", relPath)
		}
		dstPath := filepath.Join(targetDir, cleanRel)
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return fmt.Errorf("create directory for %s: %w", relPath, err)
		}
		if err := extractSinglePayloadFile(rootFS, relPath, dstPath, onLocked); err != nil {
			return err
		}
		count++
		return nil
	})
	if err != nil {
		return count, fmt.Errorf("extract installer payload: %w", err)
	}
	return count, nil
}

func extractSinglePayloadFile(rootFS fs.FS, relPath, dstPath string, onLocked func()) error {
	src, err := rootFS.Open(relPath)
	if err != nil {
		return fmt.Errorf("open payload entry %s: %w", relPath, err)
	}
	data, readErr := io.ReadAll(src)
	_ = src.Close()
	if readErr != nil {
		return fmt.Errorf("read payload entry %s: %w", relPath, readErr)
	}
	return replaceFileWithRetry(dstPath, data, 0o755, onLocked)
}

func updateUninstallerCopy(targetDir string, selfExeFn func() (string, error), onLocked func()) error {
	if selfExeFn == nil {
		return nil
	}
	selfPath, err := selfExeFn()
	if err != nil {
		return fmt.Errorf("locate installer binary: %w", err)
	}
	selfPath = filepath.Clean(strings.TrimSpace(selfPath))
	if selfPath == "" {
		return errors.New("installer binary path is empty")
	}
	uninstallPath := filepath.Join(targetDir, "TLAN-Uninstall.exe")
	if strings.EqualFold(selfPath, filepath.Clean(uninstallPath)) {
		return nil
	}
	data, err := os.ReadFile(selfPath)
	if err != nil {
		return fmt.Errorf("read installer binary %s: %w", selfPath, err)
	}
	if err := replaceFileWithRetry(uninstallPath, data, 0o755, onLocked); err != nil {
		return fmt.Errorf("write uninstaller %s: %w", uninstallPath, err)
	}
	return nil
}

func replaceFileWithRetry(dstPath string, data []byte, perm os.FileMode, onLocked func()) error {
	dir := filepath.Dir(dstPath)
	base := filepath.Base(dstPath)
	var lastErr error

	for attempt := 0; attempt < 6; attempt++ {
		tmp, err := os.CreateTemp(dir, "."+base+".upd-*")
		if err != nil {
			return fmt.Errorf("create temp file for %s: %w", dstPath, err)
		}
		tmpPath := tmp.Name()
		_, wErr := tmp.Write(data)
		sErr := tmp.Sync()
		cErr := tmp.Close()
		if wErr != nil || sErr != nil || cErr != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("stage %s: %w", dstPath, errors.Join(wErr, sErr, cErr))
		}
		_ = os.Chmod(tmpPath, perm)

		if err := moveFileReplace(tmpPath, dstPath); err == nil {
			return nil
		} else {
			_ = os.Remove(tmpPath)
			lastErr = err
		}

		if attempt == 0 && onLocked != nil {
			onLocked()
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("replace %s: %w", dstPath, lastErr)
}

var (
	kernel32Installer = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileEx    = kernel32Installer.NewProc("MoveFileExW")
)

func moveFileReplace(src, dst string) error {
	const (
		moveFileReplaceExisting = 0x1
		moveFileWriteThrough    = 0x8
	)
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	ok, _, callErr := procMoveFileEx.Call(
		uintptr(unsafe.Pointer(srcPtr)),
		uintptr(unsafe.Pointer(dstPtr)),
		uintptr(moveFileReplaceExisting|moveFileWriteThrough),
	)
	if ok == 0 {
		if callErr == nil || callErr == syscall.Errno(0) {
			return errors.New("MoveFileExW failed")
		}
		return callErr
	}
	return nil
}

func launchDetachedTLAN(exePath, workDir string) error {
	cmd := exec.Command(exePath)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	return cmd.Start()
}

func writeSilentUpdateErrorLog(logPath string, opts silentUpdateOptions, updateErr error) {
	if strings.TrimSpace(logPath) == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	entry := fmt.Sprintf(
		"[%s] TLAN %s silent-update failed (install-dir=%q wait-pid=%d launch-after=%v): %v\r\n",
		time.Now().Format(time.RFC3339),
		core.CurrentVersion,
		opts.InstallDir,
		opts.WaitPID,
		opts.LaunchAfter,
		updateErr,
	)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(entry)
	_ = f.Close()
}

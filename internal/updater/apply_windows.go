//go:build windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/private-radminlan/lanmesh/core"
	"golang.org/x/sys/windows"
)

const (
	moveFileReplaceExisting = 0x1
	moveFileWriteThrough    = 0x8
)

var (
	kernel32Updater = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileExW = kernel32Updater.NewProc("MoveFileExW")

	replaceFileFn    = atomicReplaceFile
	launchDetachedFn = launchDetachedProcess
)

// ApplyUpdate verifies the downloaded artifact, runs ShutdownApp and
// ReleaseSingleInstance, then applies either a portable EXE atomic replacement
// or a headless TLAN-Setup.exe silent-update handoff.
func ApplyUpdate(opts ApplyOptions) error {
	if opts.Release.Kind != core.ReleaseKindExe && opts.Release.Kind != core.ReleaseKindInstaller {
		return fmt.Errorf("%w: unsupported release kind %q", ErrInvalidRelease, opts.Release.Kind)
	}
	if err := verifyDownloadedArtifact(opts.DownloadedPath, opts.Release.Size, opts.Release.SHA256); err != nil {
		return err
	}

	exePath := strings.TrimSpace(opts.CurrentExePath)
	if exePath == "" {
		self, err := os.Executable()
		if err != nil {
			return fmt.Errorf("updater: resolve current executable: %w", err)
		}
		exePath = self
	}
	exePath = filepath.Clean(exePath)

	pid := opts.CurrentPID
	if pid <= 0 {
		pid = os.Getpid()
	}

	switch opts.Release.Kind {
	case core.ReleaseKindExe:
		return applyPortableExeUpdate(opts, exePath, pid)
	case core.ReleaseKindInstaller:
		return applyInstallerUpdate(opts, exePath, pid)
	default:
		return fmt.Errorf("%w: unsupported release kind %q", ErrInvalidRelease, opts.Release.Kind)
	}
}

func applyPortableExeUpdate(opts ApplyOptions, exePath string, pid int) error {
	exeInfo, err := os.Lstat(exePath)
	if err != nil {
		return fmt.Errorf("updater: stat target executable %s: %w", exePath, err)
	}
	if exeInfo.Mode()&os.ModeSymlink != 0 || !exeInfo.Mode().IsRegular() {
		return fmt.Errorf("updater: target executable %s must be a regular file", exePath)
	}

	exeDir := filepath.Dir(exePath)
	stagedPath, err := stageVerifiedCopy(opts.DownloadedPath, exeDir, filepath.Base(exePath))
	if err != nil {
		return err
	}
	keepStaged := false
	defer func() {
		if !keepStaged {
			_ = os.Remove(stagedPath)
		}
	}()

	if opts.ShutdownApp != nil {
		opts.ShutdownApp()
	}
	if opts.ReleaseSingleInstance != nil {
		opts.ReleaseSingleInstance()
	}

	oldPath := exePath + ".old"
	if err := removeIfExists(oldPath); err != nil {
		return fmt.Errorf("updater: remove stale backup %s: %w", oldPath, err)
	}

	if err := os.Rename(exePath, oldPath); err != nil {
		return fmt.Errorf("updater: move current binary aside: %w", err)
	}

	if err := replaceFileFn(stagedPath, exePath); err != nil {
		rbErr := rollbackOldBinary(oldPath, exePath)
		if rbErr != nil {
			return fmt.Errorf("updater: install new binary failed (%v); rollback also failed: %w", err, rbErr)
		}
		return fmt.Errorf("updater: install new binary failed (rolled back): %w", err)
	}
	keepStaged = true

	if err := launchDetachedFn(exePath, BuildPortableRestartArgs(pid), exeDir); err != nil {
		rbErr := rollbackOldBinary(oldPath, exePath)
		if rbErr != nil {
			return fmt.Errorf("updater: launch updated binary failed (%v); rollback also failed: %w", err, rbErr)
		}
		return fmt.Errorf("updater: launch updated binary failed (rolled back): %w", err)
	}
	return nil
}

func applyInstallerUpdate(opts ApplyOptions, exePath string, pid int) error {
	installDir := filepath.Dir(exePath)
	if strings.TrimSpace(installDir) == "" {
		return errors.New("updater: install directory could not be determined")
	}

	if opts.ShutdownApp != nil {
		opts.ShutdownApp()
	}
	if opts.ReleaseSingleInstance != nil {
		opts.ReleaseSingleInstance()
	}

	args := BuildInstallerArgs(installDir, pid)
	workDir := filepath.Dir(opts.DownloadedPath)
	if err := launchDetachedFn(opts.DownloadedPath, args, workDir); err != nil {
		return fmt.Errorf("updater: launch silent installer: %w", err)
	}
	return nil
}

// WaitForProcessExit waits up to timeout for the Windows process identified by
// pid to exit using OpenProcess(SYNCHRONIZE) and WaitForSingleObject.
func WaitForProcessExit(pid int, timeout time.Duration) error {
	if pid <= 0 {
		return nil
	}
	if pid == os.Getpid() {
		return errors.New("updater: cannot wait on current process")
	}

	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		// Process has already terminated.
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return fmt.Errorf("updater: open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(handle)

	var waitMS uint32
	if timeout > 0 {
		ms := timeout.Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		if ms >= math.MaxUint32 {
			waitMS = math.MaxUint32 - 1
		} else {
			waitMS = uint32(ms)
		}
	}

	event, waitErr := windows.WaitForSingleObject(handle, waitMS)
	if waitErr != nil {
		return fmt.Errorf("updater: wait for process %d: %w", pid, waitErr)
	}
	switch event {
	case windows.WAIT_OBJECT_0, windows.WAIT_ABANDONED:
		return nil
	case uint32(windows.WAIT_TIMEOUT):
		return fmt.Errorf("%w: pid %d still running after %s", ErrWaitTimeout, pid, timeout)
	default:
		return fmt.Errorf("updater: wait for process %d returned status 0x%x", pid, event)
	}
}

func stageVerifiedCopy(srcPath, targetDir, baseName string) (string, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", fmt.Errorf("updater: open verified binary: %w", err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp(targetDir, "."+baseName+".new-*")
	if err != nil {
		return "", fmt.Errorf("updater: create staged binary in %s: %w", targetDir, err)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		return "", fmt.Errorf("updater: stage new binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("updater: sync staged binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("updater: close staged binary: %w", err)
	}
	ok = true
	return tmpPath, nil
}

func atomicReplaceFile(src, dst string) error {
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return fmt.Errorf("encode source path: %w", err)
	}
	dstPtr, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		return fmt.Errorf("encode destination path: %w", err)
	}
	ok, _, callErr := procMoveFileExW.Call(
		uintptr(unsafe.Pointer(srcPtr)),
		uintptr(unsafe.Pointer(dstPtr)),
		uintptr(moveFileReplaceExisting|moveFileWriteThrough),
	)
	if ok == 0 {
		if callErr == nil || callErr == syscall.Errno(0) {
			return errors.New("MoveFileExW failed")
		}
		return fmt.Errorf("MoveFileExW: %w", callErr)
	}
	return nil
}

func rollbackOldBinary(oldPath, exePath string) error {
	if err := atomicReplaceFile(oldPath, exePath); err == nil {
		return nil
	}
	return os.Rename(oldPath, exePath)
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func launchDetachedProcess(exePath string, args []string, workDir string) error {
	cmd := exec.Command(exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	return cmd.Start()
}

//go:build windows

package plugins

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/winproc"
	"golang.org/x/sys/windows"
)

type spawnSpec struct {
	ExePath  string
	Args     []string
	WorkDir  string
	Sandbox  string
	ExtraEnv map[string]string
}

type spawnedProcess struct {
	PID         int
	Stdin       io.WriteCloser
	Stdout      io.ReadCloser
	Stderr      io.ReadCloser
	Wait        func() error
	Kill        func() error
	Close       func() error
	TokenSource string
}

func spawnPluginProcess(spec spawnSpec) (*spawnedProcess, error) {
	exePath, err := filepath.Abs(spec.ExePath)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin executable: %w", err)
	}
	spec.ExePath = exePath
	if strings.TrimSpace(spec.WorkDir) == "" {
		spec.WorkDir = filepath.Dir(exePath)
	}

	sandbox := strings.TrimSpace(spec.Sandbox)
	if sandbox == "" {
		sandbox = core.PluginSandboxRestricted
	}

	if sandbox == core.PluginSandboxRestricted && isCurrentProcessElevated() {
		proc, err := launchRestrictedWithJob(spec)
		if err == nil {
			return proc, nil
		}
		// Fall back to standard job-managed process if restricted token creation
		// is unsupported in this host session (e.g. non-user service token).
	}
	return launchNormalWithJob(spec)
}

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("create plugin job object: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("configure plugin job object: %w", err)
	}
	return job, nil
}

func isCurrentProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func launchRestrictedWithJob(spec spawnSpec) (*spawnedProcess, error) {
	childStdin, parentStdin, err := inheritablePipe()
	if err != nil {
		return nil, err
	}
	parentStdout, childStdout, err := inheritablePipe()
	if err != nil {
		closeWinHandles(childStdin, parentStdin)
		return nil, err
	}
	parentStderr, childStderr, err := inheritablePipe()
	if err != nil {
		closeWinHandles(childStdin, parentStdin, parentStdout, childStdout)
		return nil, err
	}
	_ = windows.SetHandleInformation(parentStdin, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(parentStdout, windows.HANDLE_FLAG_INHERIT, 0)
	_ = windows.SetHandleInformation(parentStderr, windows.HANDLE_FLAG_INHERIT, 0)

	job, err := createKillOnCloseJob()
	if err != nil {
		closeWinHandles(childStdin, parentStdin, parentStdout, childStdout, parentStderr, childStderr)
		return nil, err
	}

	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		closeWinHandles(childStdin, parentStdin, parentStdout, childStdout, parentStderr, childStderr, job)
		return nil, fmt.Errorf("create proc thread attribute list: %w", err)
	}
	defer attrList.Delete()

	handles := []windows.Handle{childStdin, childStdout, childStderr}
	if err := attrList.Update(
		windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
		unsafe.Pointer(&handles[0]),
		uintptr(len(handles))*unsafe.Sizeof(handles[0]),
	); err != nil {
		closeWinHandles(childStdin, parentStdin, parentStdout, childStdout, parentStderr, childStderr, job)
		return nil, fmt.Errorf("restrict plugin inherited handles: %w", err)
	}

	startup := windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{
			Flags:     windows.STARTF_USESTDHANDLES,
			StdInput:  childStdin,
			StdOutput: childStdout,
			StdErr:    childStderr,
		},
		ProcThreadAttributeList: attrList.List(),
	}
	startup.StartupInfo.Cb = uint32(unsafe.Sizeof(startup))

	envBlock := restrictedEnvBlock(spec.ExtraEnv)
	flags := uint32(windows.CREATE_SUSPENDED |
		windows.CREATE_NO_WINDOW |
		windows.CREATE_UNICODE_ENVIRONMENT |
		windows.EXTENDED_STARTUPINFO_PRESENT)
	cmdLine := windows.ComposeCommandLine(append([]string{spec.ExePath}, spec.Args...))

	launched, err := winproc.LaunchRestricted(winproc.LaunchOptions{
		ApplicationName:  spec.ExePath,
		CommandLine:      cmdLine,
		CurrentDirectory: spec.WorkDir,
		Environment:      &envBlock[0],
		StartupInfo:      &startup,
		CreationFlags:    flags,
		InheritHandles:   true,
	})
	closeWinHandles(childStdin, childStdout, childStderr)
	if err != nil {
		closeWinHandles(parentStdin, parentStdout, parentStderr, job)
		return nil, err
	}

	procInfo := launched.ProcessInformation
	if err := windows.AssignProcessToJobObject(job, procInfo.Process); err != nil {
		_ = windows.TerminateProcess(procInfo.Process, 1)
		closeWinHandles(procInfo.Thread, procInfo.Process, parentStdin, parentStdout, parentStderr, job)
		return nil, fmt.Errorf("assign plugin to job object: %w", err)
	}
	if _, err := windows.ResumeThread(procInfo.Thread); err != nil {
		_ = windows.TerminateProcess(procInfo.Process, 1)
		closeWinHandles(procInfo.Thread, procInfo.Process, parentStdin, parentStdout, parentStderr, job)
		return nil, fmt.Errorf("resume plugin process: %w", err)
	}
	_ = windows.CloseHandle(procInfo.Thread)

	stdinFile := os.NewFile(uintptr(parentStdin), "plugin-stdin")
	stdoutFile := os.NewFile(uintptr(parentStdout), "plugin-stdout")
	stderrFile := os.NewFile(uintptr(parentStderr), "plugin-stderr")

	var closeOnce sync.Once
	var waitOnce sync.Once
	var waitErr error
	procHandle := procInfo.Process

	waitFn := func() error {
		waitOnce.Do(func() {
			event, err := windows.WaitForSingleObject(procHandle, windows.INFINITE)
			if err != nil {
				waitErr = err
				return
			}
			if event != uint32(windows.WAIT_OBJECT_0) {
				waitErr = fmt.Errorf("unexpected wait result %#x", event)
				return
			}
			var code uint32
			if err := windows.GetExitCodeProcess(procHandle, &code); err != nil {
				waitErr = err
				return
			}
			if code != 0 {
				waitErr = fmt.Errorf("plugin process exited with status %#x", code)
			}
		})
		return waitErr
	}

	killFn := func() error {
		err1 := windows.TerminateJobObject(job, 1)
		err2 := windows.TerminateProcess(procHandle, 1)
		if err1 == nil || err2 == nil {
			return nil
		}
		return errors.Join(err1, err2)
	}

	closeFn := func() error {
		var err error
		closeOnce.Do(func() {
			err = errors.Join(
				stdinFile.Close(),
				stdoutFile.Close(),
				stderrFile.Close(),
				closeWinHandlesErr(job, procHandle),
			)
		})
		return err
	}

	return &spawnedProcess{
		PID:         int(procInfo.ProcessId),
		Stdin:       stdinFile,
		Stdout:      stdoutFile,
		Stderr:      stderrFile,
		Wait:        waitFn,
		Kill:        killFn,
		Close:       closeFn,
		TokenSource: launched.Evidence.TokenSource,
	}, nil
}

func launchNormalWithJob(spec spawnSpec) (*spawnedProcess, error) {
	job, err := createKillOnCloseJob()
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(spec.ExePath, spec.Args...)
	cmd.Dir = spec.WorkDir
	cmd.Env = mergedEnv(spec.ExtraEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NO_WINDOW,
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		_ = windows.CloseHandle(job)
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = windows.CloseHandle(job)
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}

	pid := cmd.Process.Pid
	if h, openErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid)); openErr == nil {
		_ = windows.AssignProcessToJobObject(job, h)
		_ = windows.CloseHandle(h)
	}

	var closeOnce sync.Once
	var waitOnce sync.Once
	var waitErr error

	waitFn := func() error {
		waitOnce.Do(func() {
			waitErr = cmd.Wait()
		})
		return waitErr
	}

	killFn := func() error {
		err1 := windows.TerminateJobObject(job, 1)
		err2 := cmd.Process.Kill()
		if err1 == nil || err2 == nil {
			return nil
		}
		return errors.Join(err1, err2)
	}

	closeFn := func() error {
		var err error
		closeOnce.Do(func() {
			_ = stdin.Close()
			_ = stdout.Close()
			_ = stderr.Close()
			err = closeWinHandlesErr(job)
		})
		return err
	}

	return &spawnedProcess{
		PID:         pid,
		Stdin:       stdin,
		Stdout:      stdout,
		Stderr:      stderr,
		Wait:        waitFn,
		Kill:        killFn,
		Close:       closeFn,
		TokenSource: "normal",
	}, nil
}

func inheritablePipe() (read, write windows.Handle, err error) {
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	if err = windows.CreatePipe(&read, &write, &sa, 0); err != nil {
		return 0, 0, fmt.Errorf("create plugin pipe: %w", err)
	}
	return read, write, nil
}

func closeWinHandles(handles ...windows.Handle) {
	_ = closeWinHandlesErr(handles...)
}

func closeWinHandlesErr(handles ...windows.Handle) error {
	var errs []error
	for _, h := range handles {
		if h == 0 || h == windows.InvalidHandle {
			continue
		}
		if err := windows.CloseHandle(h); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func restrictedEnvBlock(extra map[string]string) []uint16 {
	allow := []string{
		"SystemRoot", "WINDIR", "PATH", "PATHEXT", "TEMP", "TMP",
		"USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH",
		"COMPUTERNAME", "USERNAME", "USERDOMAIN", "NUMBER_OF_PROCESSORS",
		"PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "OS", "LANG", "LC_ALL",
	}
	values := make(map[string]string, len(allow)+len(extra))
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			values[k] = v
		}
	}
	for k, v := range extra {
		if k != "" {
			values[k] = v
		}
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return strings.ToUpper(keys[i]) < strings.ToUpper(keys[j]) })
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+values[k])
	}
	block := strings.Join(parts, "\x00") + "\x00\x00"
	encoded := utf16.Encode([]rune(block))
	if len(encoded) == 0 {
		encoded = []uint16{0, 0}
	}
	return encoded
}

func mergedEnv(extra map[string]string) []string {
	env := os.Environ()
	for k, v := range extra {
		if k != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

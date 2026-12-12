//go:build !windows

package plugins

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

func isCurrentProcessElevated() bool {
	return false
}

func spawnPluginProcess(spec spawnSpec) (*spawnedProcess, error) {
	exePath, err := filepath.Abs(spec.ExePath)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin executable: %w", err)
	}
	workDir := strings.TrimSpace(spec.WorkDir)
	if workDir == "" {
		workDir = filepath.Dir(exePath)
	}

	cmd := exec.Command(exePath, spec.Args...)
	cmd.Dir = workDir
	env := os.Environ()
	for k, v := range spec.ExtraEnv {
		if k != "" {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var closeOnce sync.Once
	var waitOnce sync.Once
	var waitErr error

	return &spawnedProcess{
		PID:    cmd.Process.Pid,
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
		Wait: func() error {
			waitOnce.Do(func() {
				waitErr = cmd.Wait()
			})
			return waitErr
		},
		Kill: func() error {
			return cmd.Process.Kill()
		},
		Close: func() error {
			closeOnce.Do(func() {
				_ = stdin.Close()
				_ = stdout.Close()
				_ = stderr.Close()
			})
			return nil
		},
		TokenSource: "normal",
	}, nil
}

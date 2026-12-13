//go:build !windows

package updater

import "time"

// ApplyUpdate is only implemented on Windows desktop builds.
func ApplyUpdate(_ ApplyOptions) error {
	return ErrUnsupportedPlatform
}

// WaitForProcessExit is a no-op for non-positive PIDs and unsupported on
// non-Windows builds.
func WaitForProcessExit(pid int, _ time.Duration) error {
	if pid <= 0 {
		return nil
	}
	return ErrUnsupportedPlatform
}

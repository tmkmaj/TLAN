package clientidentity

import (
	"fmt"
	"os"
)

// ConfigDir returns the active TLAN client configuration directory,
// preserving a legacy LANMesh directory if TLAN has not been initialized yet.
func ConfigDir() (string, error) {
	directory, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate client config directory: %w", err)
	}
	return configDirectory(directory)
}

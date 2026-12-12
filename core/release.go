package core

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	ReleasePlatformWindowsAMD64 = "windows-amd64"
	ReleaseKindInstaller        = "installer"
	ReleaseKindExe              = "exe"
)

var (
	releasePlatformPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	releaseFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// ClientRelease describes a server-hosted TLAN client update artifact.
type ClientRelease struct {
	Version     string    `json:"version"`
	Platform    string    `json:"platform"`
	Kind        string    `json:"kind"`     // "installer" | "exe"
	Filename    string    `json:"filename"` // safe basename only
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"` // 64 lowercase hex
	NotesZH     string    `json:"notes_zh,omitempty"`
	NotesEN     string    `json:"notes_en,omitempty"`
	PublishedAt time.Time `json:"published_at"`
}

// ClientReleaseResponse is returned by GET /api/v1/client/release and
// GET /api/v1/admin/client-release.
type ClientReleaseResponse struct {
	Available        bool           `json:"available"`
	ServerVersion    string         `json:"server_version"`
	MinClientVersion string         `json:"min_client_version,omitempty"`
	Release          *ClientRelease `json:"release,omitempty"`
	DownloadPath     string         `json:"download_path,omitempty"`
}

// ClientReleaseDownloadPath returns the canonical download path for platform.
func ClientReleaseDownloadPath(platform string) string {
	return "/api/v1/client/download?platform=" + url.QueryEscape(platform)
}

// ValidateReleasePlatform ensures platform is a safe lowercase identifier such
// as "windows-amd64".
func ValidateReleasePlatform(platform string) error {
	if !releasePlatformPattern.MatchString(platform) {
		return errors.New("invalid platform: must match ^[a-z0-9][a-z0-9-]{1,31}$")
	}
	return nil
}

// ValidateReleaseFilename ensures filename is a safe single basename with no
// directory separators or path traversal.
func ValidateReleaseFilename(filename string) error {
	if !releaseFilenamePattern.MatchString(filename) || strings.Contains(filename, "..") {
		return errors.New("invalid release filename: must be a safe basename without path separators")
	}
	return nil
}

// Validate checks all required fields of a ClientRelease record.
func (r ClientRelease) Validate() error {
	if version := strings.TrimSpace(r.Version); version == "" || len(version) > 64 {
		return errors.New("release version is required")
	} else if _, _, err := ParseMajorMinor(version); err != nil {
		return fmt.Errorf("release version: %w", err)
	}
	if err := ValidateReleasePlatform(r.Platform); err != nil {
		return err
	}
	if r.Kind != ReleaseKindInstaller && r.Kind != ReleaseKindExe {
		return errors.New("release kind must be installer or exe")
	}
	if err := ValidateReleaseFilename(r.Filename); err != nil {
		return err
	}
	if r.Size <= 0 {
		return errors.New("release size must be positive")
	}
	if err := ValidateSHA256Hex(r.SHA256); err != nil {
		return err
	}
	if len(r.NotesZH) > 4096 || strings.ContainsRune(r.NotesZH, '\x00') {
		return errors.New("release notes_zh is invalid")
	}
	if len(r.NotesEN) > 4096 || strings.ContainsRune(r.NotesEN, '\x00') {
		return errors.New("release notes_en is invalid")
	}
	return nil
}

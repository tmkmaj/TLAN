package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/coreupdate"
)

var (
	// ErrNoRelease indicates the server does not currently host a client release.
	ErrNoRelease = errors.New("updater: no client release available on server")
	// ErrInvalidRelease indicates release metadata failed validation.
	ErrInvalidRelease = errors.New("updater: invalid client release metadata")
	// ErrSizeMismatch indicates the downloaded payload size did not match release metadata.
	ErrSizeMismatch = errors.New("updater: downloaded release size mismatch")
	// ErrHashMismatch indicates the downloaded payload SHA-256 did not match release metadata.
	ErrHashMismatch = errors.New("updater: downloaded release SHA-256 mismatch")
	// ErrUnsupportedPlatform indicates self-update is unsupported on this OS.
	ErrUnsupportedPlatform = errors.New("updater: self-update is only supported on Windows")
	// ErrWaitTimeout indicates waiting for a process to exit timed out.
	ErrWaitTimeout = errors.New("updater: timed out waiting for process exit")
)

// UpdateCheckResult summarizes whether the server hosts a newer client release
// and whether the local client is Major.Minor-outdated relative to the server.
type UpdateCheckResult struct {
	Available      bool                `json:"available"`
	UpdateNeeded   bool                `json:"update_needed"`
	Outdated       bool                `json:"outdated"`
	CurrentVersion string              `json:"current_version"`
	ServerVersion  string              `json:"server_version"`
	Release        *core.ClientRelease `json:"release,omitempty"`
	DownloadPath   string              `json:"download_path,omitempty"`
}

// ApplyOptions configures applying a previously downloaded, verified release.
type ApplyOptions struct {
	Release               core.ClientRelease
	DownloadedPath        string
	CurrentExePath        string
	CurrentPID            int
	ReleaseSingleInstance func()
	ShutdownApp           func()
}

// CheckUpdate queries the server's version-gate-exempt release endpoint for
// Windows amd64 and compares the advertised release against currentVersion
// using internal/coreupdate.CompareVersions.
func CheckUpdate(api *clientapi.Client, currentVersion string) (UpdateCheckResult, error) {
	if api == nil {
		return UpdateCheckResult{}, errors.New("updater: client API is required")
	}
	cur := strings.TrimSpace(currentVersion)
	if cur == "" {
		cur = core.CurrentVersion
	}

	resp, err := api.GetClientRelease(core.ReleasePlatformWindowsAMD64)
	if err != nil {
		return UpdateCheckResult{CurrentVersion: cur}, err
	}

	res := UpdateCheckResult{
		Available:      resp.Available && resp.Release != nil,
		CurrentVersion: cur,
		ServerVersion:  strings.TrimSpace(resp.ServerVersion),
		DownloadPath:   strings.TrimSpace(resp.DownloadPath),
	}
	if resp.Release != nil {
		relCopy := *resp.Release
		res.Release = &relCopy
		if res.ServerVersion == "" {
			res.ServerVersion = strings.TrimSpace(relCopy.Version)
		}
		if res.Available && res.DownloadPath == "" {
			platform := strings.TrimSpace(relCopy.Platform)
			if platform == "" {
				platform = core.ReleasePlatformWindowsAMD64
			}
			res.DownloadPath = core.ClientReleaseDownloadPath(platform)
		}
	}

	res.Outdated = isClientOutdated(cur, res.ServerVersion, strings.TrimSpace(resp.MinClientVersion))

	if res.Available && res.Release != nil {
		cmp, cmpErr := compareSemver(res.Release.Version, cur)
		if cmpErr != nil {
			return res, fmt.Errorf("%w: %v", ErrInvalidRelease, cmpErr)
		}
		if cmp > 0 {
			res.UpdateNeeded = true
		}
	}
	return res, nil
}

func compareSemver(a, b string) (int, error) {
	return coreupdate.CompareVersions(normalizeSemver(a), normalizeSemver(b))
}

func normalizeSemver(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "V") {
		v = "v" + v[1:]
	}
	return v
}

func isClientOutdated(currentVersion, serverVersion, minClientVersion string) bool {
	if minClientVersion != "" {
		if cmp, err := compareSemver(currentVersion, minClientVersion); err == nil && cmp < 0 {
			return true
		}
	}
	if serverVersion == "" {
		return false
	}
	cMajor, cMinor, cErr := core.ParseMajorMinor(currentVersion)
	sMajor, sMinor, sErr := core.ParseMajorMinor(serverVersion)
	if cErr != nil || sErr != nil {
		return false
	}
	return cMajor < sMajor || (cMajor == sMajor && cMinor < sMinor)
}

// DownloadRelease streams the client release artifact into a unique temporary
// directory (%TEMP%\tlan-update-<rand>\<safeFilename>.part), enforces exact
// byte size and SHA-256 verification (failing closed and cleaning up on any
// mismatch), and atomically renames the verified .part file to <safeFilename>.
func DownloadRelease(ctx context.Context, api *clientapi.Client, rel core.ClientRelease, onProgress func(written, total int64)) (localPath string, cleanup func(), err error) {
	if api == nil {
		return "", nil, errors.New("updater: client API is required")
	}
	if err := rel.Validate(); err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidRelease, err)
	}
	safeName, err := sanitizeReleaseFilename(rel.Filename)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidRelease, err)
	}

	tempDir, err := os.MkdirTemp("", "tlan-update-*")
	if err != nil {
		return "", nil, fmt.Errorf("updater: create temp directory: %w", err)
	}
	cleanupFn := func() {
		_ = os.RemoveAll(tempDir)
	}
	fail := func(cause error) (string, func(), error) {
		cleanupFn()
		return "", nil, cause
	}

	partPath := filepath.Join(tempDir, safeName+".part")
	finalPath := filepath.Join(tempDir, safeName)

	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return fail(fmt.Errorf("updater: create temp file: %w", err))
	}

	bw := &boundedHashWriter{
		dst:      partFile,
		hasher:   sha256.New(),
		maxBytes: rel.Size,
	}

	var progressFn func(written, total int64)
	if onProgress != nil {
		expectedTotal := rel.Size
		progressFn = func(written, total int64) {
			if total <= 0 {
				total = expectedTotal
			}
			onProgress(written, total)
		}
	}

	apiSHA, written, dlErr := api.DownloadClientRelease(ctx, rel.Platform, bw, progressFn)
	syncErr := partFile.Sync()
	closeErr := partFile.Close()

	if dlErr != nil {
		return fail(dlErr)
	}
	if syncErr != nil {
		return fail(fmt.Errorf("updater: sync temp file: %w", syncErr))
	}
	if closeErr != nil {
		return fail(fmt.Errorf("updater: close temp file: %w", closeErr))
	}

	if written != rel.Size || bw.written != rel.Size {
		return fail(fmt.Errorf("%w: got %d bytes, want %d", ErrSizeMismatch, bw.written, rel.Size))
	}

	wantSHA := strings.ToLower(strings.TrimSpace(rel.SHA256))
	gotSHA := bw.sumHex()
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(wantSHA)) != 1 {
		return fail(fmt.Errorf("%w: got %s, want %s", ErrHashMismatch, gotSHA, wantSHA))
	}
	if apiSHA = strings.ToLower(strings.TrimSpace(apiSHA)); apiSHA != "" && subtle.ConstantTimeCompare([]byte(apiSHA), []byte(wantSHA)) != 1 {
		return fail(fmt.Errorf("%w: stream sha256 %s != %s", ErrHashMismatch, apiSHA, wantSHA))
	}

	if err := verifyDownloadedArtifact(partPath, rel.Size, wantSHA); err != nil {
		return fail(err)
	}
	if err := os.Rename(partPath, finalPath); err != nil {
		return fail(fmt.Errorf("updater: commit verified download: %w", err))
	}
	return finalPath, cleanupFn, nil
}

// BuildInstallerArgs builds the headless silent-update arguments passed to
// TLAN-Setup.exe when applying an installer release.
func BuildInstallerArgs(installDir string, waitPID int) []string {
	dir := filepath.Clean(strings.TrimSpace(installDir))
	return []string{
		"--silent-update",
		"--install-dir", dir,
		"--wait-pid", strconv.Itoa(waitPID),
		"--launch-after",
	}
}

// BuildPortableRestartArgs builds the command-line arguments passed when
// relaunching an updated portable TLAN.exe binary.
func BuildPortableRestartArgs(waitPID int) []string {
	return []string{"--wait-pid", strconv.Itoa(waitPID)}
}

// CleanupStaleOldBinary removes any leftover <exePath>.old file created by a
// prior portable self-update. If exePath is empty, the current executable path
// is used. Missing files are treated as success.
func CleanupStaleOldBinary(exePath string) error {
	target := strings.TrimSpace(exePath)
	if target == "" {
		self, err := os.Executable()
		if err != nil {
			return fmt.Errorf("updater: locate current executable: %w", err)
		}
		target = self
	}
	oldPath := filepath.Clean(target) + ".old"
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		err := os.Remove(oldPath)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("updater: remove stale binary %s: %w", oldPath, lastErr)
}

func sanitizeReleaseFilename(name string) (string, error) {
	if err := core.ValidateReleaseFilename(name); err != nil {
		return "", err
	}
	if filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return "", errors.New("filename must not contain path separators")
	}
	return name, nil
}

func verifyDownloadedArtifact(path string, expectedSize int64, expectedSHA256 string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("updater: downloaded file path is required")
	}
	if expectedSize <= 0 {
		return fmt.Errorf("%w: expected size must be positive", ErrInvalidRelease)
	}
	wantSHA := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if err := core.ValidateSHA256Hex(wantSHA); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRelease, err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("updater: stat downloaded artifact: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("updater: downloaded artifact must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return errors.New("updater: downloaded artifact must be a regular file")
	}
	if info.Size() != expectedSize {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrSizeMismatch, info.Size(), expectedSize)
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("updater: open downloaded artifact: %w", err)
	}
	defer f.Close()

	openedInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("updater: stat open downloaded artifact: %w", err)
	}
	if !os.SameFile(info, openedInfo) {
		return errors.New("updater: downloaded artifact changed during verification")
	}

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return fmt.Errorf("updater: hash downloaded artifact: %w", err)
	}
	if n != expectedSize {
		return fmt.Errorf("%w: read %d bytes, want %d", ErrSizeMismatch, n, expectedSize)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(wantSHA)) != 1 {
		return fmt.Errorf("%w: got %s, want %s", ErrHashMismatch, gotSHA, wantSHA)
	}
	return nil
}

type boundedHashWriter struct {
	dst      io.Writer
	hasher   hash.Hash
	maxBytes int64
	written  int64
}

func (w *boundedHashWriter) Write(p []byte) (int, error) {
	if w.written+int64(len(p)) > w.maxBytes {
		return 0, fmt.Errorf("%w: download exceeded expected %d bytes", ErrSizeMismatch, w.maxBytes)
	}
	n, err := w.dst.Write(p)
	if n > 0 {
		_, _ = w.hasher.Write(p[:n])
		w.written += int64(n)
	}
	return n, err
}

func (w *boundedHashWriter) sumHex() string {
	return hex.EncodeToString(w.hasher.Sum(nil))
}

package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/storage"
)

const (
	maxClientReleaseUploadBytes       = 128 << 20
	maxClientReleaseMultipartOverhead = 1 << 20
)

var releaseVersionInFilename = regexp.MustCompile(`v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)`)

func (s *Server) releasesDir() string {
	if s != nil && strings.TrimSpace(s.ReleasesDir) != "" {
		return strings.TrimSpace(s.ReleasesDir)
	}
	if s != nil && s.Store != nil {
		if dir := s.Store.DataDir(); dir != "" {
			return filepath.Join(dir, "releases")
		}
	}
	return filepath.Join(".", "releases")
}

func (s *Server) releaseArtifactPath(platform, filename string) (string, error) {
	if err := core.ValidateReleasePlatform(platform); err != nil {
		return "", err
	}
	if err := core.ValidateReleaseFilename(filename); err != nil {
		return "", err
	}
	root := filepath.Clean(s.releasesDir())
	target := filepath.Clean(filepath.Join(root, platform, filename))
	rel, err := filepath.Rel(root, target)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", errors.New("invalid release artifact path")
	}
	return target, nil
}

// SeedClientReleasesFromDisk inspects <releases_dir> at startup and registers
// any valid client release binaries placed on disk for platforms not yet tracked
// in storage.
func (s *Server) SeedClientReleasesFromDisk() error {
	if s == nil || s.Store == nil {
		return nil
	}
	root := s.releasesDir()
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	// Check platform subdirectories first (e.g. <releases_dir>/windows-amd64/).
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		platform := entry.Name()
		if core.ValidateReleasePlatform(platform) != nil {
			continue
		}
		if _, _, ok := s.resolveClientRelease(platform); ok {
			continue
		}
	}
	// Also check if a single Windows binary was dropped directly in <releases_dir>/.
	if _, _, ok := s.resolveClientRelease(core.ReleasePlatformWindowsAMD64); !ok {
		if rel, srcPath, found := s.scanReleaseDirForPlatform(root, core.ReleasePlatformWindowsAMD64); found {
			dstPath, pathErr := s.releaseArtifactPath(rel.Platform, rel.Filename)
			if pathErr == nil {
				if mkErr := os.MkdirAll(filepath.Dir(dstPath), 0o750); mkErr == nil {
					if copyErr := copyFileAtomic(srcPath, dstPath); copyErr == nil {
						if _, saveErr := s.Store.SetClientRelease(rel); saveErr == nil {
							slog.Info("seeded client release from releases directory", "platform", rel.Platform, "version", rel.Version, "filename", rel.Filename)
						}
					}
				}
			}
		}
	}
	return nil
}

func (s *Server) resolveClientRelease(platform string) (core.ClientRelease, string, bool) {
	if s == nil || s.Store == nil {
		return core.ClientRelease{}, "", false
	}
	if rel, ok := s.Store.ClientRelease(platform); ok {
		if artifactPath, err := s.releaseArtifactPath(platform, rel.Filename); err == nil {
			if info, statErr := os.Stat(artifactPath); statErr == nil && !info.IsDir() && info.Size() == rel.Size {
				return rel, artifactPath, true
			}
		}
	}
	// Lazy auto-discovery when an operator drops a binary into <releases_dir>/<platform>/.
	platformDir := filepath.Join(s.releasesDir(), platform)
	if rel, artifactPath, found := s.scanReleaseDirForPlatform(platformDir, platform); found {
		if saved, err := s.Store.SetClientRelease(rel); err == nil {
			return saved, artifactPath, true
		}
		return rel, artifactPath, true
	}
	return core.ClientRelease{}, "", false
}

func (s *Server) scanReleaseDirForPlatform(dir, platform string) (core.ClientRelease, string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return core.ClientRelease{}, "", false
	}
	// Optional sidecar release.json inside the platform directory.
	sidecarPath := filepath.Join(dir, "release.json")
	if raw, readErr := os.ReadFile(sidecarPath); readErr == nil {
		var meta core.ClientRelease
		if json.Unmarshal(raw, &meta) == nil && core.ValidateReleaseFilename(meta.Filename) == nil {
			candidatePath := filepath.Join(dir, meta.Filename)
			if info, statErr := os.Stat(candidatePath); statErr == nil && !info.IsDir() && info.Size() > 0 && info.Size() <= maxClientReleaseUploadBytes {
				if meta.Platform == "" {
					meta.Platform = platform
				}
				if meta.Version == "" {
					meta.Version = inferReleaseVersion(meta.Filename, s.currentVersion())
				}
				if meta.Kind == "" {
					meta.Kind = inferReleaseKind(meta.Filename)
				}
				meta.Size = info.Size()
				if meta.PublishedAt.IsZero() {
					meta.PublishedAt = info.ModTime().UTC()
				}
				if shaHex, hashErr := hashFileSHA256(candidatePath); hashErr == nil {
					meta.SHA256 = shaHex
					if meta.Validate() == nil {
						return meta, candidatePath, true
					}
				}
			}
		}
	}
	// Fallback: pick the best matching executable placed in dir (prefer installer over portable exe).
	var candidates []os.DirEntry
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".exe") || core.ValidateReleaseFilename(name) != nil {
			continue
		}
		candidates = append(candidates, entry)
	}
	if len(candidates) == 0 {
		return core.ClientRelease{}, "", false
	}
	sort.Slice(candidates, func(i, j int) bool {
		li := strings.ToLower(candidates[i].Name())
		lj := strings.ToLower(candidates[j].Name())
		iSetup := strings.Contains(li, "setup") || strings.Contains(li, "installer")
		jSetup := strings.Contains(lj, "setup") || strings.Contains(lj, "installer")
		if iSetup != jSetup {
			return iSetup
		}
		return li > lj
	})
	chosen := candidates[0].Name()
	chosenPath := filepath.Join(dir, chosen)
	info, err := os.Stat(chosenPath)
	if err != nil || info.IsDir() || info.Size() <= 0 || info.Size() > maxClientReleaseUploadBytes {
		return core.ClientRelease{}, "", false
	}
	shaHex, err := hashFileSHA256(chosenPath)
	if err != nil {
		return core.ClientRelease{}, "", false
	}
	rel := core.ClientRelease{
		Version:     inferReleaseVersion(chosen, s.currentVersion()),
		Platform:    platform,
		Kind:        inferReleaseKind(chosen),
		Filename:    chosen,
		Size:        info.Size(),
		SHA256:      shaHex,
		PublishedAt: info.ModTime().UTC(),
	}
	if rel.Validate() != nil {
		return core.ClientRelease{}, "", false
	}
	return rel, chosenPath, true
}

func inferReleaseKind(filename string) string {
	lower := strings.ToLower(filename)
	if strings.Contains(lower, "setup") || strings.Contains(lower, "installer") {
		return core.ReleaseKindInstaller
	}
	return core.ReleaseKindExe
}

func inferReleaseVersion(filename, fallback string) string {
	trimmed := strings.TrimSpace(filename)
	lower := strings.ToLower(trimmed)
	for _, ext := range []string{".tar.gz", ".exe", ".zip", ".run", ".gz"} {
		if strings.HasSuffix(lower, ext) {
			trimmed = trimmed[:len(trimmed)-len(ext)]
			lower = strings.ToLower(trimmed)
			break
		}
	}
	for _, suffix := range []string{
		"-windows-amd64", "-windows-arm64", "-windows-386",
		"-linux-amd64", "-linux-arm64",
		"-darwin-amd64", "-darwin-arm64",
	} {
		if strings.HasSuffix(lower, suffix) {
			trimmed = trimmed[:len(trimmed)-len(suffix)]
			break
		}
	}
	if matches := releaseVersionInFilename.FindStringSubmatch(trimmed); len(matches) == 2 {
		if _, _, err := core.ParseMajorMinor(matches[1]); err == nil {
			return matches[1]
		}
	}
	return fallback
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmpPath, _, _, err := writeTempHashedFile(filepath.Dir(dst), ".release-seed-*.tmp", in, maxClientReleaseUploadBytes)
	if err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (s *Server) buildClientReleaseResponse(platform string) core.ClientReleaseResponse {
	resp := core.ClientReleaseResponse{
		Available:        false,
		ServerVersion:    s.currentVersion(),
		MinClientVersion: strings.TrimSpace(s.MinClientVersion),
	}
	if rel, _, ok := s.resolveClientRelease(platform); ok {
		copyRel := rel
		resp.Available = true
		resp.Release = &copyRel
		resp.DownloadPath = core.ClientReleaseDownloadPath(platform)
	}
	return resp
}

// clientRelease handles GET /api/v1/client/release?platform=windows-amd64.
// This route is deliberately exempt from auth and version gating so outdated
// clients rejected with 426 can still discover the latest update.
func (s *Server) clientRelease(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	if err := core.ValidateReleasePlatform(platform); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.buildClientReleaseResponse(platform))
}

// clientReleaseDownload handles GET /api/v1/client/download?platform=windows-amd64.
// Deliberately exempt from auth and version gating so outdated clients can update.
func (s *Server) clientReleaseDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	if err := core.ValidateReleasePlatform(platform); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rel, artifactPath, ok := s.resolveClientRelease(platform)
	if !ok {
		writeError(w, http.StatusNotFound, "no client release available for platform")
		return
	}
	file, err := os.Open(artifactPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "client release file not found")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "client release file not found")
		return
	}
	w.Header().Set("X-Content-SHA256", rel.SHA256)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", rel.Filename))
	http.ServeContent(w, r, rel.Filename, info.ModTime(), file)
}

func (c *adminConsole) getClientRelease(w http.ResponseWriter, r *http.Request, requestID string) {
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	if err := core.ValidateReleasePlatform(platform); err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_PLATFORM", "平台标识无效")
		return
	}
	writeAdminData(w, http.StatusOK, requestID, c.server.buildClientReleaseResponse(platform))
}

func (c *adminConsole) uploadClientRelease(w http.ResponseWriter, r *http.Request, requestID string) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(15 * time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, maxClientReleaseUploadBytes+maxClientReleaseMultipartOverhead)
	mr, err := r.MultipartReader()
	if err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "无效的 multipart 上传请求")
		return
	}

	releasesRoot := c.server.releasesDir()
	if err := os.MkdirAll(releasesRoot, 0o750); err != nil {
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "创建客户端发布目录失败")
		return
	}

	var (
		version      string
		platform     string
		kind         string
		notesZH      string
		notesEN      string
		uploadedName string
		tempFilePath string
		fileSHA      string
		fileSize     int64
	)
	cleanupTemp := true
	defer func() {
		if cleanupTemp && tempFilePath != "" {
			_ = os.Remove(tempFilePath)
		}
	}()

	for {
		part, nextErr := mr.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(nextErr, &tooLarge) {
				writeAdminFailure(w, http.StatusRequestEntityTooLarge, requestID, "PAYLOAD_TOO_LARGE", "上传客户端安装包超过 128 MiB 限制")
				return
			}
			writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "解析上传数据失败")
			return
		}
		name := part.FormName()
		switch name {
		case "version", "platform", "kind", "notes_zh", "notes_en":
			raw, readErr := io.ReadAll(io.LimitReader(part, 8192))
			_ = part.Close()
			if readErr != nil {
				writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "读取表单字段失败")
				return
			}
			val := strings.TrimSpace(string(raw))
			switch name {
			case "version":
				version = val
			case "platform":
				platform = val
			case "kind":
				kind = strings.ToLower(val)
			case "notes_zh":
				notesZH = val
			case "notes_en":
				notesEN = val
			}
		case "file":
			if tempFilePath != "" {
				_ = part.Close()
				writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "一次只能上传一个客户端安装包")
				return
			}
			uploadedName = strings.TrimSpace(part.FileName())
			tmpPath, shaHex, size, writeErr := writeTempHashedFile(releasesRoot, ".release-upload-*.tmp", part, maxClientReleaseUploadBytes)
			_ = part.Close()
			if writeErr != nil {
				var tooLarge *http.MaxBytesError
				if errors.Is(writeErr, errUploadTooLarge) || errors.As(writeErr, &tooLarge) {
					writeAdminFailure(w, http.StatusRequestEntityTooLarge, requestID, "PAYLOAD_TOO_LARGE", "上传客户端安装包超过 128 MiB 限制")
					return
				}
				writeAdminFailure(w, http.StatusBadRequest, requestID, "UPLOAD_FAILED", "保存客户端文件失败："+writeErr.Error())
				return
			}
			tempFilePath = tmpPath
			fileSHA = shaHex
			fileSize = size
		default:
			_, _ = io.Copy(io.Discard, io.LimitReader(part, 1<<20))
			_ = part.Close()
		}
	}

	if tempFilePath == "" {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "缺少 file 客户端文件")
		return
	}
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	if kind == "" {
		kind = inferReleaseKind(uploadedName)
	}
	defaultFilename := "TLAN-Setup.exe"
	if kind == core.ReleaseKindExe {
		defaultFilename = "TLAN.exe"
	}
	filename := sanitizeUploadedFilename(uploadedName, defaultFilename)
	if version == "" {
		version = inferReleaseVersion(filename, c.server.currentVersion())
	}

	rel := core.ClientRelease{
		Version:     version,
		Platform:    platform,
		Kind:        kind,
		Filename:    filename,
		Size:        fileSize,
		SHA256:      fileSHA,
		NotesZH:     notesZH,
		NotesEN:     notesEN,
		PublishedAt: time.Now().UTC(),
	}
	if err := rel.Validate(); err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_RELEASE", "客户端版本信息无效："+err.Error())
		return
	}

	prev, hadPrev := c.server.Store.ClientRelease(platform)
	finalPath, err := c.server.releaseArtifactPath(platform, filename)
	if err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_RELEASE", err.Error())
		return
	}
	if err := os.MkdirAll(filepath.Dir(finalPath), 0o750); err != nil {
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "创建平台发布目录失败")
		return
	}
	if err := os.Rename(tempFilePath, finalPath); err != nil {
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "写入客户端文件失败")
		return
	}
	cleanupTemp = false

	saved, err := c.server.Store.SetClientRelease(rel)
	if err != nil {
		if !hadPrev || prev.Filename != rel.Filename {
			_ = os.Remove(finalPath)
		}
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "保存客户端发布元数据失败："+err.Error())
		return
	}
	if hadPrev && prev.Filename != "" && prev.Filename != saved.Filename {
		if oldPath, pathErr := c.server.releaseArtifactPath(platform, prev.Filename); pathErr == nil {
			_ = os.Remove(oldPath)
		}
	}
	logAdminAction(r, requestID, "client_release_upload", "", saved.Platform+":"+saved.Version, "ok", nil)
	writeAdminData(w, http.StatusCreated, requestID, saved)
}

func (c *adminConsole) deleteClientRelease(w http.ResponseWriter, r *http.Request, requestID string) {
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	if err := core.ValidateReleasePlatform(platform); err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_PLATFORM", "平台标识无效")
		return
	}
	deleted, err := c.server.Store.DeleteClientRelease(platform)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAdminFailure(w, http.StatusNotFound, requestID, "RELEASE_NOT_FOUND", "当前平台没有已托管的客户端版本")
			return
		}
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "删除客户端版本失败")
		return
	}
	if artifactPath, pathErr := c.server.releaseArtifactPath(platform, deleted.Filename); pathErr == nil {
		_ = os.Remove(artifactPath)
		_ = os.Remove(filepath.Join(filepath.Dir(artifactPath), "release.json"))
	}
	logAdminAction(r, requestID, "client_release_delete", "", platform, "ok", nil)
	writeAdminData(w, http.StatusOK, requestID, map[string]string{"status": "deleted", "platform": platform})
}

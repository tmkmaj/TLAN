package control

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/storage"
)

const (
	maxPluginUploadBytes       = 64 << 20
	maxPluginMultipartOverhead = 1 << 20
	maxPluginManifestBytes     = 64 << 10
)

var errUploadTooLarge = errors.New("uploaded file exceeds maximum allowed size")

func (s *Server) pluginsDir() string {
	if s != nil && strings.TrimSpace(s.PluginsDir) != "" {
		return strings.TrimSpace(s.PluginsDir)
	}
	if s != nil && s.Store != nil {
		if dir := s.Store.DataDir(); dir != "" {
			return filepath.Join(dir, "plugins")
		}
	}
	return filepath.Join(".", "plugins")
}

func (s *Server) pluginArtifactPath(pluginID, sha256Hex string) (string, error) {
	if err := core.ValidatePluginID(pluginID); err != nil {
		return "", err
	}
	if err := core.ValidateSHA256Hex(sha256Hex); err != nil {
		return "", err
	}
	root := filepath.Clean(filepath.Join(s.pluginsDir(), "artifacts"))
	target := filepath.Clean(filepath.Join(root, pluginID, sha256Hex+".bin"))
	rel, err := filepath.Rel(root, target)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", errors.New("invalid plugin artifact path")
	}
	return target, nil
}

func (s *Server) pluginsCatalog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "store unavailable")
		return
	}
	writeJSON(w, http.StatusOK, core.PluginCatalogResponse{
		Catalog:       s.Store.PluginCatalog(),
		ChannelConfig: s.Store.ChannelPluginConfig(),
	})
}

func (s *Server) pluginDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/plugins/"), "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || parts[1] != "download" {
		writeError(w, http.StatusNotFound, "endpoint not found")
		return
	}
	pluginID := parts[0]
	if err := core.ValidatePluginID(pluginID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "store unavailable")
		return
	}
	manifest, ok := s.Store.GetPlugin(pluginID)
	if !ok {
		writeError(w, http.StatusNotFound, "plugin not found")
		return
	}
	if manifest.Runtime != core.PluginRuntimeExternal || manifest.DownloadURL != core.PluginDownloadPath(pluginID) || manifest.SHA256 == "" {
		writeError(w, http.StatusNotFound, "plugin binary is not hosted on this server")
		return
	}
	artifactPath, err := s.pluginArtifactPath(pluginID, manifest.SHA256)
	if err != nil {
		writeError(w, http.StatusNotFound, "plugin artifact unavailable")
		return
	}
	file, err := os.Open(artifactPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "plugin artifact not found")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "plugin artifact not found")
		return
	}
	downloadName := pluginID + ".bin"
	if base := filepath.Base(manifest.Entrypoint); core.ValidateReleaseFilename(base) == nil {
		downloadName = base
	}
	w.Header().Set("X-Plugin-Version", manifest.Version)
	w.Header().Set("X-Plugin-SHA256", manifest.SHA256)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", downloadName))
	http.ServeContent(w, r, downloadName, info.ModTime(), file)
}

func (c *adminConsole) listPlugins(w http.ResponseWriter, requestID string) {
	writeAdminData(w, http.StatusOK, requestID, core.PluginCatalogResponse{
		Catalog:       c.server.Store.PluginCatalog(),
		ChannelConfig: c.server.Store.ChannelPluginConfig(),
	})
}

func (c *adminConsole) getPluginConfig(w http.ResponseWriter, requestID string) {
	writeAdminData(w, http.StatusOK, requestID, c.server.Store.ChannelPluginConfig())
}

func (c *adminConsole) setPluginConfig(w http.ResponseWriter, r *http.Request, requestID string) {
	var req core.ChannelPluginConfig
	if err := decodeAdminJSON(r, &req); err != nil {
		logAdminAction(r, requestID, "plugins_config", "", "", "invalid_request", err)
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "请求格式无效")
		return
	}
	saved, err := c.server.Store.SetChannelPluginConfig(req)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeAdminFailure(w, http.StatusBadRequest, requestID, "PLUGIN_NOT_FOUND", "包含未注册的插件 ID："+err.Error())
			return
		}
		logAdminAction(r, requestID, "plugins_config", "", "", "invalid_config", err)
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_PLUGIN_CONFIG", "插件配置无效："+err.Error())
		return
	}
	logAdminAction(r, requestID, "plugins_config", "", strings.Join(saved.DefaultPlugins, ","), "ok", nil)
	writeAdminData(w, http.StatusOK, requestID, saved)
}

func (c *adminConsole) registerPlugin(w http.ResponseWriter, r *http.Request, requestID string) {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType == "multipart/form-data" {
		c.registerPluginMultipart(w, r, requestID)
		return
	}
	c.registerPluginJSON(w, r, requestID)
}

func (c *adminConsole) registerPluginJSON(w http.ResponseWriter, r *http.Request, requestID string) {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPluginManifestBytes+1))
	if err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "读取插件清单失败")
		return
	}
	if len(body) > maxPluginManifestBytes {
		writeAdminFailure(w, http.StatusRequestEntityTooLarge, requestID, "PAYLOAD_TOO_LARGE", "插件清单过大")
		return
	}
	var manifest core.PluginManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		logAdminAction(r, requestID, "plugin_register", "", "", "invalid_json", err)
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "插件清单 JSON 格式无效")
		return
	}
	if core.IsBuiltinPluginID(manifest.ID) || manifest.Runtime == core.PluginRuntimeBuiltin || manifest.Builtin {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "BUILTIN_PLUGIN", "内置插件不允许覆盖注册")
		return
	}
	manifest.Runtime = core.PluginRuntimeExternal
	manifest.Builtin = false
	if manifest.DownloadURL == core.PluginDownloadPath(manifest.ID) {
		// Allow metadata updates only when the referenced artifact already exists on disk.
		artifactPath, pathErr := c.server.pluginArtifactPath(manifest.ID, manifest.SHA256)
		if pathErr != nil {
			writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_MANIFEST", "插件下载地址需要 HTTPS 或先上传插件二进制文件")
			return
		}
		if info, statErr := os.Stat(artifactPath); statErr != nil || info.IsDir() {
			writeAdminFailure(w, http.StatusBadRequest, requestID, "ARTIFACT_MISSING", "服务器上不存在对应的插件文件，请通过上传方式注册")
			return
		} else if manifest.Size == 0 {
			manifest.Size = info.Size()
		}
	} else if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(manifest.DownloadURL)), "https://") {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_MANIFEST", "外部插件下载地址必须使用 HTTPS")
		return
	}
	manifest.PublishedAt = time.Now().UTC()
	saved, err := c.server.Store.UpsertPlugin(manifest)
	if err != nil {
		logAdminAction(r, requestID, "plugin_register", "", manifest.ID, "invalid_manifest", err)
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_MANIFEST", "插件清单无效："+err.Error())
		return
	}
	logAdminAction(r, requestID, "plugin_register", "", saved.ID, "ok", nil)
	writeAdminData(w, http.StatusCreated, requestID, saved)
}

func (c *adminConsole) registerPluginMultipart(w http.ResponseWriter, r *http.Request, requestID string) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(15 * time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, maxPluginUploadBytes+maxPluginMultipartOverhead)
	mr, err := r.MultipartReader()
	if err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "无效的 multipart 上传请求")
		return
	}

	artifactsRoot := filepath.Join(c.server.pluginsDir(), "artifacts")
	if err := os.MkdirAll(artifactsRoot, 0o750); err != nil {
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "创建插件目录失败")
		return
	}

	var (
		manifestRaw    []byte
		tempBinaryPath string
		binaryFilename string
		binarySHA      string
		binarySize     int64
	)
	cleanupTemp := true
	defer func() {
		if cleanupTemp && tempBinaryPath != "" {
			_ = os.Remove(tempBinaryPath)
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
				writeAdminFailure(w, http.StatusRequestEntityTooLarge, requestID, "PAYLOAD_TOO_LARGE", "上传插件超过 64 MiB 限制")
				return
			}
			writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "解析上传数据失败")
			return
		}
		switch part.FormName() {
		case "manifest":
			raw, readErr := io.ReadAll(io.LimitReader(part, maxPluginManifestBytes+1))
			_ = part.Close()
			if readErr != nil {
				writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "读取插件清单失败")
				return
			}
			if len(raw) > maxPluginManifestBytes {
				writeAdminFailure(w, http.StatusRequestEntityTooLarge, requestID, "PAYLOAD_TOO_LARGE", "插件清单过大")
				return
			}
			manifestRaw = raw
		case "binary":
			if tempBinaryPath != "" {
				_ = part.Close()
				writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "一次只能上传一个插件二进制文件")
				return
			}
			binaryFilename = strings.TrimSpace(part.FileName())
			tmpPath, shaHex, size, writeErr := writeTempHashedFile(artifactsRoot, ".plugin-upload-*.tmp", part, maxPluginUploadBytes)
			_ = part.Close()
			if writeErr != nil {
				var tooLarge *http.MaxBytesError
				if errors.Is(writeErr, errUploadTooLarge) || errors.As(writeErr, &tooLarge) {
					writeAdminFailure(w, http.StatusRequestEntityTooLarge, requestID, "PAYLOAD_TOO_LARGE", "上传插件超过 64 MiB 限制")
					return
				}
				writeAdminFailure(w, http.StatusBadRequest, requestID, "UPLOAD_FAILED", "保存插件二进制失败："+writeErr.Error())
				return
			}
			tempBinaryPath = tmpPath
			binarySHA = shaHex
			binarySize = size
		default:
			_, _ = io.Copy(io.Discard, io.LimitReader(part, 1<<20))
			_ = part.Close()
		}
	}

	if len(manifestRaw) == 0 {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "缺少 manifest 字段")
		return
	}
	if tempBinaryPath == "" {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_REQUEST", "缺少 binary 插件文件")
		return
	}
	var manifest core.PluginManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_MANIFEST", "插件清单 JSON 格式无效")
		return
	}
	if core.IsBuiltinPluginID(manifest.ID) || manifest.Runtime == core.PluginRuntimeBuiltin || manifest.Builtin {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "BUILTIN_PLUGIN", "内置插件不允许覆盖上传")
		return
	}
	manifest.Runtime = core.PluginRuntimeExternal
	manifest.Builtin = false
	if strings.TrimSpace(manifest.Entrypoint) == "" {
		base := sanitizeUploadedFilename(binaryFilename, manifest.ID+".exe")
		manifest.Entrypoint = base
	}
	manifest.DownloadURL = core.PluginDownloadPath(manifest.ID)
	manifest.SHA256 = binarySHA
	manifest.Size = binarySize
	manifest.PublishedAt = time.Now().UTC()
	if err := manifest.ValidateExternalDownload(); err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_MANIFEST", "插件清单无效："+err.Error())
		return
	}

	prev, hadPrev := c.server.Store.GetPlugin(manifest.ID)
	finalPath, err := c.server.pluginArtifactPath(manifest.ID, binarySHA)
	if err != nil {
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_MANIFEST", err.Error())
		return
	}
	if err := os.MkdirAll(filepath.Dir(finalPath), 0o750); err != nil {
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "创建插件存储目录失败")
		return
	}
	if err := os.Rename(tempBinaryPath, finalPath); err != nil {
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "写入插件文件失败")
		return
	}
	cleanupTemp = false

	saved, err := c.server.Store.UpsertPlugin(manifest)
	if err != nil {
		if !hadPrev || prev.SHA256 != binarySHA {
			_ = os.Remove(finalPath)
		}
		writeAdminFailure(w, http.StatusInternalServerError, requestID, "INTERNAL_ERROR", "保存插件元数据失败："+err.Error())
		return
	}
	if hadPrev && prev.SHA256 != "" && prev.SHA256 != saved.SHA256 {
		if oldPath, pathErr := c.server.pluginArtifactPath(prev.ID, prev.SHA256); pathErr == nil {
			_ = os.Remove(oldPath)
		}
	}
	logAdminAction(r, requestID, "plugin_upload", "", saved.ID, "ok", nil)
	writeAdminData(w, http.StatusCreated, requestID, saved)
}

func (c *adminConsole) deletePlugin(w http.ResponseWriter, r *http.Request, requestID, pluginID string) {
	deleted, err := c.server.Store.DeletePlugin(pluginID)
	if err != nil {
		if errors.Is(err, storage.ErrBuiltinPlugin) {
			writeAdminFailure(w, http.StatusBadRequest, requestID, "BUILTIN_PLUGIN", "内置插件不允许删除")
			return
		}
		if errors.Is(err, storage.ErrNotFound) {
			writeAdminFailure(w, http.StatusNotFound, requestID, "PLUGIN_NOT_FOUND", "插件不存在")
			return
		}
		writeAdminFailure(w, http.StatusBadRequest, requestID, "INVALID_PLUGIN_ID", "插件 ID 无效")
		return
	}
	if deleted.SHA256 != "" {
		if artifactPath, pathErr := c.server.pluginArtifactPath(deleted.ID, deleted.SHA256); pathErr == nil {
			_ = os.Remove(artifactPath)
			_ = os.Remove(filepath.Dir(artifactPath))
		}
	}
	logAdminAction(r, requestID, "plugin_delete", "", deleted.ID, "ok", nil)
	writeAdminData(w, http.StatusOK, requestID, map[string]string{"status": "deleted", "id": deleted.ID})
}

func writeTempHashedFile(dir, pattern string, r io.Reader, maxBytes int64) (tmpPath string, shaHex string, size int64, err error) {
	tmpFile, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", "", 0, err
	}
	tmpPath = tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o640); err != nil {
		return "", "", 0, err
	}
	hasher := sha256.New()
	limited := io.LimitReader(r, maxBytes+1)
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if err != nil {
		return "", "", 0, err
	}
	if written > maxBytes {
		return "", "", 0, errUploadTooLarge
	}
	if written == 0 {
		return "", "", 0, errors.New("uploaded file is empty")
	}
	if err := tmpFile.Sync(); err != nil {
		return "", "", 0, err
	}
	if err := tmpFile.Close(); err != nil {
		return "", "", 0, err
	}
	cleanup = false
	return tmpPath, hex.EncodeToString(hasher.Sum(nil)), written, nil
}

func sanitizeUploadedFilename(raw, fallback string) string {
	base := strings.TrimSpace(filepath.Base(strings.ReplaceAll(raw, "\\", "/")))
	if core.ValidateReleaseFilename(base) == nil {
		return base
	}
	return fallback
}

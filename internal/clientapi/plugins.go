package clientapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"

	"github.com/private-radminlan/lanmesh/core"
)

// PluginCatalogResponse mirrors core.PluginCatalogResponse so callers can use
// either clientapi.PluginCatalogResponse or core.PluginCatalogResponse.
type PluginCatalogResponse = core.PluginCatalogResponse

// GetPlugins retrieves the server's plugin catalog and channel plugin config.
func (c *Client) GetPlugins() (PluginCatalogResponse, error) {
	var resp PluginCatalogResponse
	err := c.request(http.MethodGet, "/api/v1/plugins", nil, &resp)
	return resp, err
}

// SetInstalledPlugins advertises the local device's currently installed and
// enabled plugin IDs to the control server so peers can verify mutual support.
func (c *Client) SetInstalledPlugins(nid core.NetworkID, did core.DeviceID, plugins []string) (Device, error) {
	if plugins == nil {
		plugins = []string{}
	}
	var dev Device
	path := "/api/v1/networks/" + url.PathEscape(nid.String()) + "/devices/" + url.PathEscape(did.String()) + "/plugins"
	err := c.request(http.MethodPost, path, map[string]any{"installed_plugins": plugins}, &dev)
	return dev, err
}

// DownloadPlugin streams a server-hosted external plugin binary to dst while
// computing its SHA-256 digest and invoking onProgress.
func (c *Client) DownloadPlugin(ctx context.Context, pluginID string, dst io.Writer, onProgress func(written, total int64)) (string, int64, error) {
	if err := core.ValidatePluginID(pluginID); err != nil {
		return "", 0, err
	}
	return c.DownloadPluginURL(ctx, core.PluginDownloadPath(pluginID), dst, onProgress)
}

// DownloadPluginURL streams a plugin binary from either a server-relative path
// (using TLAN authentication) or an external HTTPS URL (without sending TLAN
// tokens). Plaintext external HTTP URLs are rejected.
func (c *Client) DownloadPluginURL(ctx context.Context, downloadURL string, dst io.Writer, onProgress func(written, total int64)) (string, int64, error) {
	if c == nil || c.BaseURL == "" {
		return "", 0, fmt.Errorf("server URL is required")
	}
	if dst == nil {
		return "", 0, errors.New("destination writer is required")
	}
	downloadURL = strings.TrimSpace(downloadURL)
	if downloadURL == "" {
		return "", 0, errors.New("download URL is required")
	}
	if ctx == nil {
		ctx = c.Context
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var targetURL string
	sendAuth := false
	if strings.HasPrefix(downloadURL, "/") {
		targetURL = c.BaseURL + downloadURL
		sendAuth = true
	} else {
		parsed, err := url.Parse(downloadURL)
		if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
			return "", 0, errors.New("external plugin download URL must use https://")
		}
		targetURL = downloadURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, err
	}
	if sendAuth {
		c.setAuthHeaders(req)
	}
	resp, err := c.streamingHTTPClient().Do(req)
	if err != nil {
		return "", 0, &networkRequestError{err: err}
	}
	defer resp.Body.Close()
	if sendAuth {
		serverVer := strings.TrimSpace(resp.Header.Get("X-Server-Version"))
		clientVer := strings.TrimSpace(c.AgentVersion)
		if resp.StatusCode == http.StatusUpgradeRequired {
			var envelope struct {
				Error string `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&envelope)
			if envelope.Error == "" {
				envelope.Error = resp.Status
			}
			return "", 0, &VersionMismatchError{
				ServerVersion: serverVer,
				ClientVersion: clientVer,
				Message:       envelope.Error,
				StatusCode:    resp.StatusCode,
				httpErr:       &HTTPError{StatusCode: resp.StatusCode, Message: envelope.Error},
			}
		}
		if serverVer != "" && clientVer != "" {
			if err := core.MajorMinorCompatible(serverVer, clientVer); err != nil {
				return "", 0, &VersionMismatchError{
					ServerVersion: serverVer,
					ClientVersion: clientVer,
					Message:       err.Error(),
				}
			}
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&envelope)
		if envelope.Error == "" {
			envelope.Error = resp.Status
		}
		return "", 0, &HTTPError{StatusCode: resp.StatusCode, Message: envelope.Error}
	}
	shaHex, written, err := copyWithSHA256Progress(dst, resp.Body, resp.ContentLength, onProgress)
	if err != nil {
		return "", written, err
	}
	if expected := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Plugin-SHA256"))); expected != "" && expected != shaHex {
		return "", written, fmt.Errorf("plugin sha256 mismatch: got %s, server header %s", shaHex, expected)
	}
	return shaHex, written, nil
}

// GetPlugins retrieves the full plugin catalog and channel plugin config as admin.
func (c *AdminClient) GetPlugins() (PluginCatalogResponse, error) {
	var resp PluginCatalogResponse
	err := c.request(http.MethodGet, "/api/v1/admin/plugins", nil, &resp)
	return resp, err
}

// SetChannelPluginConfig updates the channel's recommended default plugins and
// menu visibility preference.
func (c *AdminClient) SetChannelPluginConfig(cfg core.ChannelPluginConfig) (core.ChannelPluginConfig, error) {
	var saved core.ChannelPluginConfig
	err := c.request(http.MethodPost, "/api/v1/admin/plugins/config", cfg, &saved)
	return saved, err
}

// RegisterPluginManifest registers an external plugin backed by an external HTTPS URL.
func (c *AdminClient) RegisterPluginManifest(manifest core.PluginManifest) (core.PluginManifest, error) {
	var saved core.PluginManifest
	err := c.request(http.MethodPost, "/api/v1/admin/plugins/register", manifest, &saved)
	return saved, err
}

// RegisterPluginMultipart uploads an external plugin manifest and binary to the
// deployed TLAN server, which computes its SHA-256 and hosts it for clients.
func (c *AdminClient) RegisterPluginMultipart(ctx context.Context, manifest core.PluginManifest, filename string, binary io.Reader) (core.PluginManifest, error) {
	if c == nil || c.Token == "" {
		return core.PluginManifest{}, &AdminAPIError{Code: "UNAUTHORIZED", Message: "admin token is required"}
	}
	if c.BaseURL == "" {
		return core.PluginManifest{}, fmt.Errorf("server URL is required")
	}
	if binary == nil {
		return core.PluginManifest{}, errors.New("plugin binary reader is required")
	}
	if ctx == nil {
		ctx = c.Context
	}
	if ctx == nil {
		ctx = context.Background()
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return core.PluginManifest{}, err
	}
	if strings.TrimSpace(filename) == "" {
		filename = manifest.ID + ".bin"
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		if err := mw.WriteField("manifest", string(manifestBytes)); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		part, err := mw.CreateFormFile("binary", filename)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(part, binary); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.CloseWithError(mw.Close())
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/admin/plugins/register", pr)
	if err != nil {
		_ = pr.Close()
		return core.PluginManifest{}, err
	}
	req.Header.Set("X-Admin-Token", c.Token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.streamingHTTPClient().Do(req)
	if err != nil {
		return core.PluginManifest{}, fmt.Errorf("control service unavailable: %w", err)
	}
	defer resp.Body.Close()
	var saved core.PluginManifest
	if err := decodeAdminResponse(resp, &saved); err != nil {
		return core.PluginManifest{}, err
	}
	return saved, nil
}

// DeletePlugin removes an admin-registered custom plugin (built-in plugins cannot be deleted).
func (c *AdminClient) DeletePlugin(pluginID string) error {
	return c.request(http.MethodDelete, "/api/v1/admin/plugins/"+url.PathEscape(pluginID), nil, nil)
}

func copyWithSHA256Progress(dst io.Writer, src io.Reader, total int64, onProgress func(written, total int64)) (string, int64, error) {
	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	var written int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, wErr := dst.Write(chunk); wErr != nil {
				return "", written, wErr
			}
			_, _ = hasher.Write(chunk)
			written += int64(n)
			if onProgress != nil {
				onProgress(written, total)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", written, readErr
		}
	}
	return hex.EncodeToString(hasher.Sum(nil)), written, nil
}

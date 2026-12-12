package clientapi

import (
	"context"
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

// UploadClientReleaseRequest describes a client release binary uploaded by an
// administrator to the deployed TLAN server.
type UploadClientReleaseRequest struct {
	Version  string
	Platform string
	Kind     string // "installer" | "exe"
	Filename string
	NotesZH  string
	NotesEN  string
	Body     io.Reader
}

// GetClientRelease queries GET /api/v1/client/release?platform=... without
// applying client-side Major.Minor rejection so outdated clients rejected with
// HTTP 426 can still discover and download the latest client release.
func (c *Client) GetClientRelease(platform string) (core.ClientReleaseResponse, error) {
	if c == nil || c.BaseURL == "" {
		return core.ClientReleaseResponse{}, fmt.Errorf("server URL is required")
	}
	platform = strings.TrimSpace(platform)
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	path := "/api/v1/client/release?platform=" + url.QueryEscape(platform)
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		var out core.ClientReleaseResponse
		err := c.doUncheckedGetJSON(ctx, httpClient, path, &out)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if attempt == 3 || !requestErrorRetryable(ctx, err) {
			return core.ClientReleaseResponse{}, err
		}
		if err := waitForRetry(ctx, c.retryDelayFor(attempt)); err != nil {
			return core.ClientReleaseResponse{}, fmt.Errorf("%w: %w", err, lastErr)
		}
	}
	return core.ClientReleaseResponse{}, lastErr
}

func (c *Client) doUncheckedGetJSON(ctx context.Context, httpClient *http.Client, path string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	if c.AgentVersion != "" {
		req.Header.Set("X-Client-Version", c.AgentVersion)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return &networkRequestError{err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&envelope)
		if envelope.Error == "" {
			envelope.Error = resp.Status
		}
		return &HTTPError{StatusCode: resp.StatusCode, Message: envelope.Error}
	}
	if target == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		return fmt.Errorf("decode server response: %w", err)
	}
	return nil
}

// DownloadClientRelease streams GET /api/v1/client/download?platform=... to dst
// without applying client-side Major.Minor rejection, computing SHA-256 on the
// fly and reporting progress via onProgress.
func (c *Client) DownloadClientRelease(ctx context.Context, platform string, dst io.Writer, onProgress func(written, total int64)) (string, int64, error) {
	if c == nil || c.BaseURL == "" {
		return "", 0, fmt.Errorf("server URL is required")
	}
	if dst == nil {
		return "", 0, errors.New("destination writer is required")
	}
	platform = strings.TrimSpace(platform)
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	if ctx == nil {
		ctx = c.Context
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+core.ClientReleaseDownloadPath(platform), nil)
	if err != nil {
		return "", 0, err
	}
	if c.AgentVersion != "" {
		req.Header.Set("X-Client-Version", c.AgentVersion)
	}
	resp, err := c.streamingHTTPClient().Do(req)
	if err != nil {
		return "", 0, &networkRequestError{err: err}
	}
	defer resp.Body.Close()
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
	if expected := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Content-SHA256"))); expected != "" && expected != shaHex {
		return "", written, fmt.Errorf("release sha256 mismatch: got %s, server header %s", shaHex, expected)
	}
	return shaHex, written, nil
}

// GetClientRelease queries the current hosted client release metadata via the admin API.
func (c *AdminClient) GetClientRelease(platform string) (core.ClientReleaseResponse, error) {
	platform = strings.TrimSpace(platform)
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	var resp core.ClientReleaseResponse
	err := c.request(http.MethodGet, "/api/v1/admin/client-release?platform="+url.QueryEscape(platform), nil, &resp)
	return resp, err
}

// UploadClientRelease uploads a client update package (installer or portable exe)
// to the deployed TLAN server via multipart/form-data.
func (c *AdminClient) UploadClientRelease(ctx context.Context, req UploadClientReleaseRequest) (core.ClientRelease, error) {
	if c == nil || c.Token == "" {
		return core.ClientRelease{}, &AdminAPIError{Code: "UNAUTHORIZED", Message: "admin token is required"}
	}
	if c.BaseURL == "" {
		return core.ClientRelease{}, fmt.Errorf("server URL is required")
	}
	if req.Body == nil {
		return core.ClientRelease{}, errors.New("release file body is required")
	}
	if ctx == nil {
		ctx = c.Context
	}
	if ctx == nil {
		ctx = context.Background()
	}
	platform := strings.TrimSpace(req.Platform)
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		if req.Kind == core.ReleaseKindExe {
			filename = "TLAN.exe"
		} else {
			filename = "TLAN-Setup.exe"
		}
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		fields := map[string]string{
			"version":  strings.TrimSpace(req.Version),
			"platform": platform,
			"kind":     strings.TrimSpace(req.Kind),
			"notes_zh": req.NotesZH,
			"notes_en": req.NotesEN,
		}
		for k, v := range fields {
			if err := mw.WriteField(k, v); err != nil {
				_ = pw.CloseWithError(err)
				return
			}
		}
		part, err := mw.CreateFormFile("file", filename)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(part, req.Body); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.CloseWithError(mw.Close())
	}()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/admin/client-release", pr)
	if err != nil {
		_ = pr.Close()
		return core.ClientRelease{}, err
	}
	httpReq.Header.Set("X-Admin-Token", c.Token)
	httpReq.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.streamingHTTPClient().Do(httpReq)
	if err != nil {
		return core.ClientRelease{}, fmt.Errorf("control service unavailable: %w", err)
	}
	defer resp.Body.Close()
	var saved core.ClientRelease
	if err := decodeAdminResponse(resp, &saved); err != nil {
		return core.ClientRelease{}, err
	}
	return saved, nil
}

// DeleteClientRelease removes the hosted client release for platform.
func (c *AdminClient) DeleteClientRelease(platform string) error {
	platform = strings.TrimSpace(platform)
	if platform == "" {
		platform = core.ReleasePlatformWindowsAMD64
	}
	return c.request(http.MethodDelete, "/api/v1/admin/client-release?platform="+url.QueryEscape(platform), nil, nil)
}

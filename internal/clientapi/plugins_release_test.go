package clientapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/private-radminlan/lanmesh/core"
)

func TestVersionMismatchErrorAndReleaseBypass(t *testing.T) {
	payload := []byte("fake-windows-installer-bytes-v1.5.0")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Server-Version", "1.5.0")
		switch r.URL.Path {
		case "/api/v1/session":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUpgradeRequired)
			_, _ = w.Write([]byte(`{"error":"version_mismatch: client 1.4.1 is incompatible with server 1.5.0 (major.minor must match)"}`))
		case "/api/v1/client/release":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(core.ClientReleaseResponse{
				Available:     true,
				ServerVersion: "1.5.0",
				DownloadPath:  core.ClientReleaseDownloadPath("windows-amd64"),
				Release: &core.ClientRelease{
					Version:  "1.5.0",
					Platform: "windows-amd64",
					Kind:     core.ReleaseKindInstaller,
					Filename: "TLAN-Setup-1.5.0.exe",
					Size:     int64(len(payload)),
					SHA256:   shaHex,
				},
			})
		case "/api/v1/client/download":
			w.Header().Set("X-Content-SHA256", shaHex)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	c := New(ts.URL, "member_tok")
	c.AgentVersion = "1.4.1"

	_, err := c.Session()
	var vmErr *VersionMismatchError
	if !errors.As(err, &vmErr) {
		t.Fatalf("Session() error = %T (%v), want *VersionMismatchError", err, err)
	}
	if !strings.HasPrefix(vmErr.Error(), "version_mismatch:") {
		t.Fatalf("VersionMismatchError.Error() = %q, want prefix version_mismatch:", vmErr.Error())
	}
	if vmErr.ServerVersion != "1.5.0" || vmErr.ClientVersion != "1.4.1" {
		t.Fatalf("unexpected VersionMismatchError fields: %+v", vmErr)
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("expected wrapped 426 HTTPError, got %v", httpErr)
	}

	// Even with mismatched AgentVersion, GetClientRelease and DownloadClientRelease MUST succeed.
	relResp, err := c.GetClientRelease("windows-amd64")
	if err != nil {
		t.Fatalf("GetClientRelease failed for outdated client: %v", err)
	}
	if !relResp.Available || relResp.Release == nil || relResp.Release.Version != "1.5.0" {
		t.Fatalf("unexpected release response: %+v", relResp)
	}

	var buf bytes.Buffer
	var lastWritten int64
	gotSHA, gotSize, err := c.DownloadClientRelease(context.Background(), "windows-amd64", &buf, func(written, total int64) {
		lastWritten = written
	})
	if err != nil {
		t.Fatalf("DownloadClientRelease failed for outdated client: %v", err)
	}
	if gotSHA != shaHex || gotSize != int64(len(payload)) || lastWritten != gotSize || !bytes.Equal(buf.Bytes(), payload) {
		t.Fatalf("download mismatch: sha=%s size=%d last=%d", gotSHA, gotSize, lastWritten)
	}
}

func TestClientAndAdminPluginMethods(t *testing.T) {
	binData := []byte("external-plugin-binary")
	binSum := sha256.Sum256(binData)
	binSHA := hex.EncodeToString(binSum[:])

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Server-Version", "1.5.0")
		switch {
		case r.URL.Path == "/api/v1/plugins" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(PluginCatalogResponse{
				Catalog:       []core.PluginManifest{core.BuiltinFileTransferManifest()},
				ChannelConfig: core.ChannelPluginConfig{DefaultPlugins: []string{"file-transfer"}},
			})
		case r.URL.Path == "/api/v1/plugins/my-ext/download" && r.Method == http.MethodGet:
			w.Header().Set("X-Plugin-SHA256", binSHA)
			_, _ = w.Write(binData)
		case r.URL.Path == "/api/v1/networks/net1/devices/dev1/plugins" && r.Method == http.MethodPost:
			var req struct {
				InstalledPlugins []string `json:"installed_plugins"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(Device{ID: "dev1", InstalledPlugins: req.InstalledPlugins})
		case r.URL.Path == "/api/v1/admin/plugins/register" && r.Method == http.MethodPost:
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				if err := r.ParseMultipartForm(1 << 20); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				var m core.PluginManifest
				_ = json.Unmarshal([]byte(r.FormValue("manifest")), &m)
				f, _, err := r.FormFile("binary")
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				raw, _ := io.ReadAll(f)
				f.Close()
				m.Size = int64(len(raw))
				m.SHA256 = binSHA
				m.DownloadURL = core.PluginDownloadPath(m.ID)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": m, "request_id": "r1"})
				return
			}
			var m core.PluginManifest
			_ = json.NewDecoder(r.Body).Decode(&m)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": m, "request_id": "r2"})
		case r.URL.Path == "/api/v1/admin/client-release" && r.Method == http.MethodPost:
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			f, hdr, err := r.FormFile("file")
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			raw, _ := io.ReadAll(f)
			f.Close()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"data": core.ClientRelease{
					Version:  r.FormValue("version"),
					Platform: r.FormValue("platform"),
					Kind:     r.FormValue("kind"),
					Filename: hdr.Filename,
					Size:     int64(len(raw)),
					SHA256:   binSHA,
				},
				"request_id": "r3",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	c := New(ts.URL, "member_tok")
	c.AgentVersion = "1.5.0"

	cat, err := c.GetPlugins()
	if err != nil || len(cat.Catalog) != 1 || cat.Catalog[0].ID != core.PluginIDFileTransfer {
		t.Fatalf("GetPlugins = (%+v, %v)", cat, err)
	}
	dev, err := c.SetInstalledPlugins("net1", "dev1", []string{core.PluginIDFileTransfer})
	if err != nil || len(dev.InstalledPlugins) != 1 {
		t.Fatalf("SetInstalledPlugins = (%+v, %v)", dev, err)
	}
	var out bytes.Buffer
	gotSHA, gotSize, err := c.DownloadPlugin(context.Background(), "my-ext", &out, nil)
	if err != nil || gotSHA != binSHA || gotSize != int64(len(binData)) {
		t.Fatalf("DownloadPlugin = (%s, %d, %v)", gotSHA, gotSize, err)
	}

	ac := NewAdmin(ts.URL, "admin_secret_token")
	saved, err := ac.RegisterPluginMultipart(context.Background(), core.PluginManifest{
		ID: "my-ext", Name: "My Ext", Version: "1.5.0", APIVersion: 1, Runtime: core.PluginRuntimeExternal, Entrypoint: "my-ext.exe",
	}, "my-ext.exe", bytes.NewReader(binData))
	if err != nil || saved.SHA256 != binSHA {
		t.Fatalf("RegisterPluginMultipart = (%+v, %v)", saved, err)
	}
	rel, err := ac.UploadClientRelease(context.Background(), UploadClientReleaseRequest{
		Version: "1.5.0", Platform: "windows-amd64", Kind: core.ReleaseKindExe, Filename: "TLAN.exe", Body: bytes.NewReader(binData),
	})
	if err != nil || rel.Filename != "TLAN.exe" || rel.Size != int64(len(binData)) {
		t.Fatalf("UploadClientRelease = (%+v, %v)", rel, err)
	}
}

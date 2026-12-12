package control

import (
	"net/http"
	"strings"
	"time"
)

func (s *Server) allowPublicAdminAttempt(ip string) bool {
	now := time.Now()
	s.publicAdminMu.Lock()
	defer s.publicAdminMu.Unlock()
	if s.publicAdminAttempts == nil {
		s.publicAdminAttempts = make(map[string]adminWindow)
	}
	for key, window := range s.publicAdminAttempts {
		if now.Sub(window.start) >= adminLoginWindow {
			delete(s.publicAdminAttempts, key)
		}
	}
	window, exists := s.publicAdminAttempts[ip]
	if !exists && len(s.publicAdminAttempts) >= adminAttemptCap {
		return false
	}
	if window.start.IsZero() || now.Sub(window.start) >= adminLoginWindow {
		window = adminWindow{start: now}
	}
	if window.count >= adminLoginLimit {
		s.publicAdminAttempts[ip] = window
		return false
	}
	s.publicAdminAttempts[ip] = window
	return true
}

func (s *Server) notePublicAdminFailure(ip string) {
	now := time.Now()
	s.publicAdminMu.Lock()
	defer s.publicAdminMu.Unlock()
	if s.publicAdminAttempts == nil {
		s.publicAdminAttempts = make(map[string]adminWindow)
	}
	for key, window := range s.publicAdminAttempts {
		if now.Sub(window.start) >= adminLoginWindow {
			delete(s.publicAdminAttempts, key)
		}
	}
	window, exists := s.publicAdminAttempts[ip]
	if !exists && len(s.publicAdminAttempts) >= adminAttemptCap {
		return
	}
	if window.start.IsZero() || now.Sub(window.start) >= adminLoginWindow {
		window = adminWindow{start: now}
	}
	window.count++
	s.publicAdminAttempts[ip] = window
}

func (s *Server) resetPublicAdminFailures(ip string) {
	s.publicAdminMu.Lock()
	delete(s.publicAdminAttempts, ip)
	s.publicAdminMu.Unlock()
}

func (s *Server) adminAPI(w http.ResponseWriter, r *http.Request) {
	if !adminIdentity(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	requestID := adminRequestID()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Request-ID", requestID)
	console := &adminConsole{server: s}
	switch {
	case r.URL.Path == "/api/v1/admin/overview" && r.Method == http.MethodGet:
		console.overview(w, requestID)
	case r.URL.Path == "/api/v1/admin/members" && r.Method == http.MethodGet:
		console.members(w, requestID)
	case r.URL.Path == "/api/v1/admin/relay-sessions" && r.Method == http.MethodGet:
		console.relaySessions(w, requestID)
	case r.URL.Path == "/api/v1/admin/frp-port-range" && r.Method == http.MethodPost:
		console.setFRPPortRange(w, r, requestID)
	case r.URL.Path == "/api/v1/admin/server-display" && r.Method == http.MethodPost:
		console.setServerDisplay(w, r, requestID)
	case r.URL.Path == "/api/v1/admin/network-name" && r.Method == http.MethodPost:
		console.setNetworkName(w, r, requestID)
	case r.URL.Path == "/api/v1/admin/plugins" && r.Method == http.MethodGet:
		console.listPlugins(w, requestID)
	case r.URL.Path == "/api/v1/admin/plugins/config" && r.Method == http.MethodGet:
		console.getPluginConfig(w, requestID)
	case r.URL.Path == "/api/v1/admin/plugins/config" && r.Method == http.MethodPost:
		console.setPluginConfig(w, r, requestID)
	case r.URL.Path == "/api/v1/admin/plugins/register" && r.Method == http.MethodPost:
		console.registerPlugin(w, r, requestID)
	case strings.HasPrefix(r.URL.Path, "/api/v1/admin/plugins/") && r.Method == http.MethodDelete:
		pluginID := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/plugins/")
		if strings.Contains(pluginID, "/") || pluginID == "" {
			writeAdminFailure(w, http.StatusNotFound, requestID, "NOT_FOUND", "接口不存在")
			return
		}
		console.deletePlugin(w, r, requestID, pluginID)
	case r.URL.Path == "/api/v1/admin/client-release" && r.Method == http.MethodGet:
		console.getClientRelease(w, r, requestID)
	case r.URL.Path == "/api/v1/admin/client-release" && r.Method == http.MethodPost:
		console.uploadClientRelease(w, r, requestID)
	case r.URL.Path == "/api/v1/admin/client-release" && r.Method == http.MethodDelete:
		console.deleteClientRelease(w, r, requestID)
	case strings.HasPrefix(r.URL.Path, "/api/v1/admin/members/") && r.Method == http.MethodPost:
		console.memberActionForPrefix(w, r, requestID, "/api/v1/admin/members/")
	case r.URL.Path == "/api/v1/admin/overview" || r.URL.Path == "/api/v1/admin/members" || r.URL.Path == "/api/v1/admin/relay-sessions" || r.URL.Path == "/api/v1/admin/frp-port-range" || r.URL.Path == "/api/v1/admin/server-display" || r.URL.Path == "/api/v1/admin/network-name" || r.URL.Path == "/api/v1/admin/plugins" || r.URL.Path == "/api/v1/admin/plugins/config" || r.URL.Path == "/api/v1/admin/plugins/register" || r.URL.Path == "/api/v1/admin/client-release" || strings.HasPrefix(r.URL.Path, "/api/v1/admin/plugins/") || strings.HasPrefix(r.URL.Path, "/api/v1/admin/members/"):
		writeAdminFailure(w, http.StatusMethodNotAllowed, requestID, "METHOD_NOT_ALLOWED", "请求方法不允许")
	default:
		writeAdminFailure(w, http.StatusNotFound, requestID, "NOT_FOUND", "接口不存在")
	}
}

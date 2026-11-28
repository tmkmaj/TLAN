package control

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/enrollment"
	"github.com/private-radminlan/lanmesh/internal/storage"
)

type memberKey struct{}

func memberIdentity(r *http.Request) (storage.MemberCredential, bool) {
	v, ok := r.Context().Value(memberKey{}).(storage.MemberCredential)
	return v, ok
}
func memberRouteAllowed(r *http.Request, c storage.MemberCredential) bool {
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if r.URL.Path == "/api/v1/session" {
		return r.Method == http.MethodGet
	}
	if r.URL.Path == "/api/v1/relay/sessions" {
		return r.Method == http.MethodPost
	}
	if r.URL.Path == "/api/v1/relay/stream" {
		return r.Method == http.MethodGet
	}
	if len(p) == 5 && p[0] == "api" && p[1] == "v1" && p[2] == "devices" && p[3] == c.DeviceID && p[4] == "heartbeat" {
		return r.Method == http.MethodPost
	}
	if len(p) < 5 || p[0] != "api" || p[1] != "v1" || p[2] != "networks" || p[3] != c.NetworkID || p[4] != "devices" {
		return false
	}
	if len(p) == 5 {
		return r.Method == http.MethodGet || (r.Method == http.MethodDelete && r.URL.Query().Get("id") == c.DeviceID)
	}
	if len(p) != 7 {
		return false
	}
	if r.Method == http.MethodGet && p[6] == "candidates" {
		return true
	}
	return p[5] == c.DeviceID && ((p[6] == "candidates" || p[6] == "diagnostics" || p[6] == "forwarding" || p[6] == "name") && r.Method == http.MethodPost || p[6] == "diagnostics" && r.Method == http.MethodGet)
}

type joinWindow struct {
	Start time.Time
	Count int
}

func (s *Server) allowEnrollment(r *http.Request) bool {
	// Deliberately ignore untrusted forwarded headers. A reverse proxy's clients
	// share the budget; this endpoint is intended for a small private group.
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	now := time.Now()
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	if s.joinAttempts == nil {
		s.joinAttempts = make(map[string]joinWindow)
	}
	for key, window := range s.joinAttempts {
		if now.Sub(window.Start) > time.Minute {
			delete(s.joinAttempts, key)
		}
	}
	if len(s.joinAttempts) >= 2048 {
		return false
	}
	w := s.joinAttempts[ip]
	if w.Start.IsZero() {
		w.Start = now
	}
	w.Count++
	s.joinAttempts[ip] = w
	return w.Count <= 12
}
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.writeVersionHeader(w)
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	reportedVersion := strings.TrimSpace(r.Header.Get(clientVersionHeader))
	if err := s.checkMajorMinor(reportedVersion); err != nil {
		writeError(w, http.StatusUpgradeRequired, err.Error())
		return
	}
	if err := s.clientVersionAllowed(reportedVersion); err != nil {
		writeError(w, http.StatusUpgradeRequired, err.Error())
		return
	}
	var req struct {
		Code           string                     `json:"code"`
		Device         core.RegisterDeviceRequest `json:"device"`
		IdempotencyKey string                     `json:"idempotency_key,omitempty"`
	}
	// Bound unauthenticated enrollment payload to 16 KiB before checking admin
	// bypass so oversized requests cannot bypass rate-limiting.
	if !decodeStrictJSONLimit(w, r, &req, 16<<10) {
		return
	}
	idempotencyKey := strings.TrimSpace(req.IdempotencyKey)
	if idempotencyKey != "" && !validIdempotencyKey(idempotencyKey) {
		writeError(w, 400, "invalid idempotency_key")
		return
	}
	admin := s.adminTokenMatches(req.Code)
	if !admin {
		if !s.allowEnrollment(r) {
			w.Header().Set("Retry-After", "60")
			writeError(w, 429, "too many join attempts")
			return
		}
		s.joinSlotsOnce.Do(func() { s.joinSlots = make(chan struct{}, 2) })
		select {
		case s.joinSlots <- struct{}{}:
			defer func() { <-s.joinSlots }()
		default:
			writeError(w, 429, "too many join attempts")
			return
		}
	}
	if s.DisableEnrollment && !admin {
		writeError(w, 503, "private enrollment is disabled")
		return
	}
	if err := req.Device.Validate(); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if !admin {
		if err := s.Store.VerifyPrivateJoinCode(req.Code); err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, storage.ErrInvalidPassword) {
				status = http.StatusUnauthorized
			}
			writeError(w, status, err.Error())
			return
		}
	}
	if idempotencyKey != "" {
		if cached, ok := s.lookupCachedEnrollment(req.Device.DeviceID.String(), idempotencyKey, admin, req.Code); ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(cached)
			return
		}
	}
	if !admin && s.Store.HasActivePrivateMemberCredential(req.Device.DeviceID) {
		memberToken := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		cred, ok := s.Store.AuthenticateMember(memberToken)
		if !ok || cred.DeviceID != req.Device.DeviceID.String() {
			writeError(w, http.StatusConflict, "device is already enrolled; authenticate with the existing member token or an admin token to re-enroll")
			return
		}
	}
	if _, err := enrollment.Seal(req.Device.WireGuardPublicKey, nil); err != nil {
		writeError(w, 400, "invalid device key")
		return
	}
	var n storage.NetworkSummary
	var member storage.Device
	var token string
	var err error
	if admin {
		n, member, token, err = s.Store.EnrollPrivateAsAdmin(req.Device)
	} else {
		n, member, token, err = s.Store.EnrollPrivate(req.Device, req.Code)
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrInvalidPassword) {
			status = http.StatusUnauthorized
		}
		if errors.Is(err, storage.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	if reportedVersion != "" {
		_ = s.Store.SetClientVersion(core.DeviceID(member.ID), reportedVersion)
	}
	serverDisplay := storage.DefaultServerDisplay
	if s.Store != nil {
		serverDisplay = s.Store.ServerDisplay()
	}
	plain, _ := json.Marshal(struct {
		Network       storage.NetworkSummary      `json:"network"`
		Member        storage.Device              `json:"member"`
		Token         string                      `json:"token"`
		Admin         bool                        `json:"admin,omitempty"`
		ServerDisplay storage.ServerDisplayConfig `json:"server_display"`
	}{n, member, token, admin, serverDisplay})
	sealed, err := enrollment.Seal(req.Device.WireGuardPublicKey, plain)
	if err != nil {
		writeError(w, 400, "invalid device key")
		return
	}
	if idempotencyKey != "" {
		if encoded, marshalErr := json.Marshal(sealed); marshalErr == nil {
			s.storeCachedEnrollment(req.Device.DeviceID.String(), idempotencyKey, admin, req.Code, encoded)
		}
	}
	writeJSON(w, http.StatusCreated, sealed)
}

const (
	enrollCacheTTL        = 10 * time.Minute
	enrollCacheMaxEntries = 512
)

func validIdempotencyKey(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func (s *Server) lookupCachedEnrollment(deviceID, key string, admin bool, code string) (json.RawMessage, bool) {
	now := time.Now()
	codeHash := sha256.Sum256([]byte(code))
	cacheKey := deviceID + ":" + key
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	if s.enrollCache == nil {
		return nil, false
	}
	entry, ok := s.enrollCache[cacheKey]
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expiresAt) {
		delete(s.enrollCache, cacheKey)
		return nil, false
	}
	if entry.deviceID != deviceID || entry.admin != admin {
		return nil, false
	}
	if !admin && subtle.ConstantTimeCompare(entry.codeHash[:], codeHash[:]) != 1 {
		return nil, false
	}
	return entry.sealed, true
}

func (s *Server) storeCachedEnrollment(deviceID, key string, admin bool, code string, sealed json.RawMessage) {
	now := time.Now()
	cacheKey := deviceID + ":" + key
	codeHash := sha256.Sum256([]byte(code))
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	if s.enrollCache == nil {
		s.enrollCache = make(map[string]cachedEnrollment)
	}
	for k, entry := range s.enrollCache {
		if !now.Before(entry.expiresAt) {
			delete(s.enrollCache, k)
		}
	}
	for len(s.enrollCache) >= enrollCacheMaxEntries {
		for k := range s.enrollCache {
			delete(s.enrollCache, k)
			break
		}
	}
	s.enrollCache[cacheKey] = cachedEnrollment{
		deviceID:  deviceID,
		admin:     admin,
		codeHash:  codeHash,
		sealed:    sealed,
		expiresAt: now.Add(enrollCacheTTL),
	}
}
func (s *Server) memberSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	c, ok := memberIdentity(r)
	if !ok {
		writeError(w, 403, "member token required")
		return
	}
	n, err := s.Store.NetworkSummary(c.NetworkID)
	if err != nil {
		writeError(w, 404, "membership not found")
		return
	}
	devices, err := s.Store.ListDevices(c.NetworkID)
	if err != nil {
		writeError(w, 404, "membership not found")
		return
	}
	serverDisplay := s.Store.ServerDisplay()
	for _, m := range devices {
		if m.ID == c.DeviceID {
			writeJSON(w, 200, map[string]any{"network": n, "member": m, "server_display": serverDisplay})
			return
		}
	}
	writeError(w, 404, "membership not found")
}

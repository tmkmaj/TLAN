package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/diagreport"
	"github.com/private-radminlan/lanmesh/internal/frpauth"
	"github.com/private-radminlan/lanmesh/internal/network"
	"github.com/private-radminlan/lanmesh/internal/observability"
	"github.com/private-radminlan/lanmesh/internal/storage"
)

type Server struct {
	DisableEnrollment   bool
	joinMu              sync.Mutex
	joinAttempts        map[string]joinWindow
	joinSlots           chan struct{}
	joinSlotsOnce       sync.Once
	publicAdminMu       sync.Mutex
	publicAdminAttempts map[string]adminWindow
	Store               *storage.Store
	AdminToken          string
	StartedAt           time.Time
	ControlListen       string
	ControlTLS          bool
	AdminListen         string
	AdminTLS            bool
	// MinClientVersion is the oldest release client the server still serves.
	// Empty disables the gate; beta builds are never gated.
	MinClientVersion       string
	ServerVersion          string
	RequireMajorMinorMatch bool
	DataDirSummary         string
	PluginsDir             string
	ReleasesDir            string
	Relay                  *network.RelayBroker
	FRP              *frpauth.Store
	FRPBootstrap     func() (FRPBootstrapConfig, error)
	relayMu          sync.Mutex
	relayStreamMu    sync.Mutex
	relayStreamTotal int
	relayStreams     map[core.DeviceID]int
	relayPairs       map[string]network.RelayTicket
	enrollMu         sync.Mutex
	enrollCache      map[string]cachedEnrollment
	enrollChallenges map[string]enrollmentChallengeEntry
}

type cachedEnrollment struct {
	deviceID  string
	publicKey string
	tokenHash string
	admin     bool
	codeHash  [32]byte
	sealed    json.RawMessage
	expiresAt time.Time
}

type enrollmentChallengeEntry struct {
	deviceID  string
	publicKey string
	popKey    []byte
	expiresAt time.Time
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/api/v1/client/release", s.clientRelease)
	mux.HandleFunc("/api/v1/client/download", s.clientReleaseDownload)
	mux.HandleFunc("/api/v1/enroll", s.enroll)
	mux.HandleFunc("/api/v1/enroll/challenge", s.enrollChallenge)
	mux.HandleFunc("/api/v1/session", s.memberSession)
	mux.HandleFunc("/api/v1/status", s.status)
	mux.HandleFunc("/api/v1/plugins", s.pluginsCatalog)
	mux.HandleFunc("/api/v1/plugins/", s.pluginDownload)
	mux.HandleFunc("/api/v1/admin/", s.adminAPI)
	mux.HandleFunc("/api/v1/networks", s.networks)
	mux.HandleFunc("/api/v1/networks/", s.network)
	mux.HandleFunc("/api/v1/devices/register", s.registerDevice)
	mux.HandleFunc("/api/v1/devices/", s.device)
	mux.HandleFunc("/api/v1/frp/leases", s.frpLeases)
	mux.HandleFunc("/api/v1/frp/leases/", s.frpLease)
	mux.HandleFunc("/api/v1/frp/capabilities", s.frpCapabilities)
	mux.HandleFunc("/api/v1/frp/port-range", s.frpPortRange)
	mux.HandleFunc("/api/v1/frp/bootstrap", s.frpBootstrap)
	mux.HandleFunc("/api/v1/frp/services", s.frpServices)
	mux.HandleFunc("/api/v1/frp/services/requests", s.frpServiceRequests)
	mux.HandleFunc("/api/v1/frp/services/pending", s.frpPendingServices)
	mux.HandleFunc("/api/v1/frp/services/requested", s.frpRequestedServices)
	mux.HandleFunc("/api/v1/frp/services/", s.frpService)
	mux.HandleFunc("/api/v1/relay/sessions", s.relaySessions)
	mux.HandleFunc("/api/v1/relay/stream", s.relayStream)
	return logging(s.auth(mux))
}

type adminKey struct{}

func adminIdentity(r *http.Request) bool {
	value, _ := r.Context().Value(adminKey{}).(bool)
	return value
}

func isAdminAPIPath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/admin/")
}

func (s *Server) adminTokenMatches(token string) bool {
	return adminTokenMatches(token, s.AdminToken)
}

func (s *Server) writeVersionHeader(w http.ResponseWriter) {
	if s != nil && (s.RequireMajorMinorMatch || strings.TrimSpace(s.ServerVersion) != "") {
		w.Header().Set(serverVersionHeader, s.currentVersion())
	}
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.writeVersionHeader(w)
		if r.URL.Path == "/health" || r.URL.Path == "/api/v1/enroll" || r.URL.Path == "/api/v1/enroll/challenge" || r.URL.Path == "/api/v1/client/release" || r.URL.Path == "/api/v1/client/download" {
			next.ServeHTTP(w, r)
			return
		}
		token := r.Header.Get("X-Admin-Token")
		explicitAdminHeader := token != ""
		if token == "" {
			token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		adminAttempt := isAdminAPIPath(r.URL.Path) || explicitAdminHeader || (token != "" && !strings.HasPrefix(token, "member_"))
		if adminAttempt {
			ip := adminClientIP(r)
			if s.adminTokenMatches(token) {
				s.resetPublicAdminFailures(ip)
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), adminKey{}, true)))
				return
			}
			if !s.allowPublicAdminAttempt(ip) {
				w.Header().Set("Retry-After", "900")
				writeError(w, http.StatusTooManyRequests, "too many admin attempts")
				return
			}
			s.notePublicAdminFailure(ip)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if s.adminTokenMatches(token) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), adminKey{}, true)))
			return
		}
		if credential, ok := s.Store.AuthenticateMember(token); ok && (frpRouteAllowed(r) || memberRouteAllowed(r, credential)) {
			reported := strings.TrimSpace(r.Header.Get(clientVersionHeader))
			if reported != "" {
				_ = s.Store.SetClientVersion(core.DeviceID(credential.DeviceID), reported)
			}
			if err := s.checkMajorMinor(reported); err != nil {
				writeError(w, http.StatusUpgradeRequired, err.Error())
				return
			}
			if err := s.clientVersionAllowed(reported); err != nil {
				writeError(w, http.StatusUpgradeRequired, err.Error())
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), memberKey{}, credential)))
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized")
	})
}
func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	relay := "disabled"
	if s.Relay != nil {
		relay = "enabled"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service":    "tlan-control",
		"version":    s.currentVersion(),
		"stage":      "encrypted-ipv4-mesh",
		"networks":   len(s.Store.ListNetworks()),
		"data_plane": "wireguard-go + Wintun/Linux TUN; IPv4 encapsulation",
		"relay":      relay,
	})
}

func (s *Server) relaySessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.Relay == nil {
		writeError(w, http.StatusServiceUnavailable, "relay listener is disabled")
		return
	}
	var req struct {
		NetworkID      string `json:"network_id"`
		SourceDeviceID string `json:"source_device_id"`
		TargetDeviceID string `json:"target_device_id"`
		TTLSeconds     int    `json:"ttl_seconds,omitempty"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	networkID, err := core.NewNetworkID(req.NetworkID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	source, err := core.NewDeviceID(req.SourceDeviceID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	target, err := core.NewDeviceID(req.TargetDeviceID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if credential, ok := memberIdentity(r); ok && (credential.NetworkID != networkID.String() || credential.DeviceID != source.String()) {
		writeError(w, http.StatusForbidden, "member permission denied")
		return
	}
	if !s.Store.RegisteredDeviceExists(source) || !s.Store.RegisteredDeviceExists(target) ||
		!s.Store.NetworkMembershipExists(networkID, source) || !s.Store.NetworkMembershipExists(networkID, target) {
		writeError(w, http.StatusNotFound, "both relay devices must be registered members of the network")
		return
	}
	if req.TTLSeconds < 0 || req.TTLSeconds > 3600 {
		writeError(w, http.StatusBadRequest, "ttl_seconds must be 0-3600")
		return
	}
	ttl := 5 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	callerDevice := source
	if credential, ok := memberIdentity(r); ok {
		callerDevice = core.DeviceID(credential.DeviceID)
	}
	s.relayMu.Lock()
	defer s.relayMu.Unlock()
	if s.relayPairs == nil {
		s.relayPairs = make(map[string]network.RelayTicket)
	}
	left, right := source.String(), target.String()
	if left > right {
		left, right = right, left
	}
	pairKey := networkID.String() + "/" + left + "/" + right
	for key, ticket := range s.relayPairs {
		if !s.Relay.SessionActive(ticket) {
			delete(s.relayPairs, key)
		}
	}
	if ticket, ok := s.relayPairs[pairKey]; ok {
		if extended, active := s.Relay.ExtendSession(ticket, ttl); active {
			s.relayPairs[pairKey] = extended
			writeJSON(w, http.StatusCreated, extended.TicketFor(callerDevice))
			return
		}
		delete(s.relayPairs, pairKey)
	}
	ticket, err := s.Relay.CreateSession(source, target, ttl)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, network.ErrRelayCapacity) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err.Error())
		return
	}
	s.relayPairs[pairKey] = ticket
	writeJSON(w, http.StatusCreated, ticket.TicketFor(callerDevice))
}

func (s *Server) networks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"networks": s.Store.ListNetworks()})
	case http.MethodPost:
		var req struct {
			Name     string `json:"name"`
			Password string `json:"password"`
			CIDR     string `json:"cidr"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		network, err := s.Store.CreateNetwork(req.Name, req.Password, req.CIDR)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, network)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) network(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/networks/"), "/"), "/")
	if len(parts) != 2 && len(parts) != 4 {
		writeError(w, http.StatusNotFound, "endpoint not found")
		return
	}
	id := parts[0]
	if len(parts) == 4 && parts[1] == "devices" {
		s.networkDevice(w, r, id, parts[2], parts[3])
		return
	}
	if len(parts) != 2 {
		writeError(w, http.StatusNotFound, "endpoint not found")
		return
	}
	switch parts[1] {
	case "join":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Password  string `json:"password"`
			DeviceID  string `json:"device_id,omitempty"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		var device storage.Device
		var err error
		if strings.TrimSpace(req.DeviceID) != "" {
			registeredID, idErr := core.NewDeviceID(req.DeviceID)
			if idErr != nil {
				writeError(w, http.StatusBadRequest, idErr.Error())
				return
			}
			device, err = s.Store.JoinRegisteredNetwork(core.NetworkID(id), req.Name, req.Password, registeredID)
		} else {
			device, err = s.Store.JoinNetwork(id, req.Name, req.PublicKey, req.Password)
		}
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			}
			if errors.Is(err, storage.ErrConflict) {
				status = http.StatusConflict
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, device)
	case "devices":
		s.devices(w, r, id)
	default:
		writeError(w, http.StatusNotFound, "endpoint not found")
	}
}

func (s *Server) registerDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req core.RegisterDeviceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	device, created, err := s.Store.RegisterDevice(req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrConflict) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	if created {
		writeJSON(w, http.StatusCreated, device)
	} else {
		writeJSON(w, http.StatusOK, device)
	}
}

func (s *Server) device(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/devices/"), "/"), "/")
	if len(parts) != 2 || parts[1] != "heartbeat" {
		writeError(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, err := core.NewDeviceID(parts[0])
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	device, err := s.Store.Heartbeat(id)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, device)
}

func (s *Server) networkDevice(w http.ResponseWriter, r *http.Request, networkID, deviceID, action string) {
	nid, err := core.NewNetworkID(networkID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	did, err := core.NewDeviceID(deviceID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch action {
	case "name":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		member, err := s.Store.RenameDevice(networkID, deviceID, req.Name)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, member)
	case "forwarding":
		if r.Method != http.MethodPost {
			writeError(w, 405, "method not allowed")
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		member, err := s.Store.SetForwarding(networkID, deviceID, req.Enabled)
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, member)
	case "plugins":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			InstalledPlugins []string `json:"installed_plugins"`
		}
		if !decodeStrictJSONLimit(w, r, &req, 8<<10) {
			return
		}
		member, err := s.Store.SetDeviceInstalledPlugins(networkID, deviceID, req.InstalledPlugins)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			} else if errors.Is(err, storage.ErrBlocked) {
				status = http.StatusForbidden
			}
			writeError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, member)
	case "candidates":
		switch r.Method {
		case http.MethodGet:
			record, err := s.Store.GetCandidates(nid, did)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, storage.ErrNotFound) {
					status = http.StatusNotFound
				}
				writeError(w, status, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, record)
		case http.MethodPost:
			var req struct {
				Candidates []core.Candidate `json:"candidates"`
			}
			if !decodeJSON(w, r, &req) {
				return
			}
			if len(req.Candidates) > 256 {
				writeError(w, http.StatusBadRequest, "too many candidates")
				return
			}
			candidates := req.Candidates[:0]
			invalid := 0
			var firstAddress string
			var firstErr error
			for _, candidate := range req.Candidates {
				if err := candidate.Validate(); err != nil {
					invalid++
					if firstErr == nil {
						firstAddress, firstErr = candidate.Address, err
					}
					continue
				}
				candidates = append(candidates, candidate)
			}
			if invalid > 0 {
				slog.Warn("discarding invalid candidates", "network", nid.String(), "device", did.String(), "count", invalid, "first_address", firstAddress, "first_error", firstErr)
			}
			record, err := s.Store.SetCandidates(nid, did, candidates)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, storage.ErrNotFound) {
					status = http.StatusNotFound
				}
				writeError(w, status, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, record)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case "diagnostics":
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			reports, err := s.Store.ListDiagnostics(nid, did)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
		case http.MethodPost:
			var req struct {
				Checks    []storage.DiagnosticCheck `json:"checks"`
				FRPReport json.RawMessage           `json:"frp_report,omitempty"`
			}
			if !decodeStrictJSONLimit(w, r, &req, diagreport.MaxRequestBytes) {
				return
			}
			report, err := s.Store.SaveDiagnostics(storage.DiagnosticReport{DeviceID: did, NetworkID: nid, Checks: req.Checks, FRPReport: req.FRPReport})
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, storage.ErrNotFound) {
					status = http.StatusNotFound
				}
				writeError(w, status, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, report)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	default:
		writeError(w, http.StatusNotFound, "endpoint not found")
	}
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request, id string) {
	switch r.Method {
	case http.MethodGet:
		devices, err := s.Store.ListDevices(id)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
	case http.MethodDelete:
		deviceID := r.URL.Query().Get("id")
		if deviceID == "" {
			writeError(w, http.StatusBadRequest, "id is required")
			return
		}
		if s.FRP != nil {
			if err := s.FRP.RevokeDevice(id, deviceID); err != nil {
				writeFRPError(w, err)
				return
			}
		}
		if err := s.Store.RemoveDevice(id, deviceID); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, storage.ErrNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err.Error())
			return
		}
		s.invalidateEnrollCache(deviceID)
		if s.Relay != nil {
			dev := core.DeviceID(deviceID)
			s.Relay.DisconnectDevice(dev)
			s.relayMu.Lock()
			for key, ticket := range s.relayPairs {
				if ticket.Source == dev || ticket.Target == dev {
					delete(s.relayPairs, key)
				}
			}
			s.relayMu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}
func decodeStrictJSONLimit(w http.ResponseWriter, r *http.Request, target any, limit int) bool {
	defer r.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, int64(limit)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeDecodeError(w, err)
		return false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("trailing JSON value")
		}
		writeDecodeError(w, err)
		return false
	}
	return true
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "diagnostic request is too large")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	defer r.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := decoder.Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
func logging(next http.Handler) http.Handler {
	return observability.HTTPMiddleware(slog.Default(), next)
}

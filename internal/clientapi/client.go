package clientapi

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/diagreport"
	"github.com/private-radminlan/lanmesh/internal/enrollment"
	"github.com/private-radminlan/lanmesh/internal/frpauth"
)

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
	Context context.Context
	// AgentVersion is reported to the server so it can gate outdated clients.
	AgentVersion string

	retryDelay func(attempt int) time.Duration
}

type networkRequestError struct{ err error }

func (e *networkRequestError) Error() string { return "control service unavailable: " + e.err.Error() }
func (e *networkRequestError) Unwrap() error { return e.err }

type Network struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CIDR      string    `json:"cidr"`
	CreatedAt time.Time `json:"created_at"`
	Devices   int       `json:"devices"`
}

type Device struct {
	Forwarding       *bool     `json:"forwarding,omitempty"`
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	VirtualIP        string    `json:"virtual_ip"`
	Online           bool      `json:"online"`
	JoinedAt         time.Time `json:"joined_at"`
	PublicKey        string    `json:"public_key,omitempty"`
	LastSeen         time.Time `json:"last_seen"`
	InstalledPlugins []string  `json:"installed_plugins,omitempty"`
}

type ServerDisplayConfig struct {
	Mode  string `json:"mode"`
	Alias string `json:"alias,omitempty"`
}

type FRPBootstrapConfig struct {
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	Transport     string `json:"transport,omitempty"`
	TLSServerName string `json:"tls_server_name,omitempty"`
	ServerID      string `json:"server_id,omitempty"`
	Token         string `json:"token,omitempty"`
	CAPEM         string `json:"ca_pem,omitempty"`
}

type Membership struct {
	Network        Network                  `json:"network"`
	Member         Device                   `json:"member"`
	Token          string                   `json:"token,omitempty"`
	Admin          bool                     `json:"admin,omitempty"`
	ServerDisplay  ServerDisplayConfig      `json:"server_display,omitempty"`
	ChannelPlugins core.ChannelPluginConfig `json:"channel_plugins,omitempty"`
}

// NewIdempotencyKey generates a URL-safe random token for idempotent enrollment retries.
func NewIdempotencyKey() string {
	var buf [16]byte
	if _, err := cryptorand.Read(buf[:]); err != nil {
		return ""
	}
	return "enr_" + hex.EncodeToString(buf[:])
}

func (c *Client) Enroll(code string, device core.RegisterDeviceRequest, privateKey string) (Membership, error) {
	return c.EnrollWithIdempotencyKey(code, device, privateKey, NewIdempotencyKey())
}

func (c *Client) EnrollWithIdempotencyKey(code string, device core.RegisterDeviceRequest, privateKey, idempotencyKey string) (Membership, error) {
	var sealed enrollment.Envelope
	payload := map[string]any{"code": code, "device": device}
	if strings.TrimSpace(idempotencyKey) != "" {
		payload["idempotency_key"] = strings.TrimSpace(idempotencyKey)
	}
	err := c.request(http.MethodPost, "/api/v1/enroll", payload, &sealed)
	if err != nil {
		// When re-enrolling an already-registered device without an active
		// member token (e.g. after being kicked or after a dropped initial
		// response across server restart), prove possession of the device's
		// X25519 private key via the single-use challenge endpoint. Older
		// servers without /api/v1/enroll/challenge cleanly return the original
		// 409 error for backward compatibility.
		var httpErr *HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusConflict && strings.TrimSpace(privateKey) != "" {
			var challenge core.EnrollmentChallenge
			chalReq := map[string]any{"code": code, "device": device}
			if chalErr := c.request(http.MethodPost, "/api/v1/enroll/challenge", chalReq, &challenge); chalErr == nil {
				if proof, proofErr := core.ComputeEnrollmentProof(privateKey, device, challenge); proofErr == nil {
					retryPayload := map[string]any{"code": code, "device": device, "proof": proof}
					if strings.TrimSpace(idempotencyKey) != "" {
						retryPayload["idempotency_key"] = strings.TrimSpace(idempotencyKey)
					}
					if retryErr := c.request(http.MethodPost, "/api/v1/enroll", retryPayload, &sealed); retryErr == nil {
						err = nil
					} else {
						err = retryErr
					}
				}
			}
		}
		if err != nil {
			return Membership{}, err
		}
	}
	plain, err := enrollment.Open(privateKey, sealed)
	if err != nil {
		return Membership{}, fmt.Errorf("open enrollment response: %w", err)
	}
	var membership Membership
	if err = json.Unmarshal(plain, &membership); err != nil {
		return Membership{}, err
	}
	if membership.Member.ID != device.DeviceID.String() || membership.Member.PublicKey != device.WireGuardPublicKey || !strings.HasPrefix(membership.Token, "member_") {
		return Membership{}, fmt.Errorf("invalid enrollment identity")
	}
	return membership, nil
}
func (c *Client) Session() (Membership, error) {
	var m Membership
	err := c.request(http.MethodGet, "/api/v1/session", nil, &m)
	return m, err
}
func (c *Client) SetForwarding(nid core.NetworkID, did core.DeviceID, enabled bool) (Device, error) {
	var d Device
	err := c.request(http.MethodPost, "/api/v1/networks/"+nid.String()+"/devices/"+did.String()+"/forwarding", map[string]bool{"enabled": enabled}, &d)
	return d, err
}
func (c *Client) RenameSelf(nid core.NetworkID, did core.DeviceID, name string) (Device, error) {
	var d Device
	err := c.request(http.MethodPost, "/api/v1/networks/"+nid.String()+"/devices/"+did.String()+"/name", map[string]string{"name": name}, &d)
	return d, err
}

type RegisteredDevice struct {
	Identity    core.DeviceIdentity `json:"identity"`
	DisplayName string              `json:"display_name,omitempty"`
	CreatedAt   time.Time           `json:"created_at"`
	LastSeen    time.Time           `json:"last_seen"`
	Online      bool                `json:"online"`
}

type CandidateRecord struct {
	DeviceID   core.DeviceID    `json:"device_id"`
	NetworkID  core.NetworkID   `json:"network_id"`
	Candidates []core.Candidate `json:"candidates"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

type DiagnosticCheck struct {
	Name    string    `json:"name"`
	Status  string    `json:"status"`
	Detail  string    `json:"detail,omitempty"`
	Checked time.Time `json:"checked"`
}

type DiagnosticReport struct {
	DeviceID  core.DeviceID     `json:"device_id"`
	NetworkID core.NetworkID    `json:"network_id"`
	Checks    []DiagnosticCheck `json:"checks"`
	FRPReport json.RawMessage   `json:"frp_report,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

type RelayTicket struct {
	SessionID string        `json:"session_id"`
	Source    core.DeviceID `json:"source"`
	Target    core.DeviceID `json:"target"`
	Secret    string        `json:"secret"`
	ExpiresAt time.Time     `json:"expires_at"`
}

func New(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"), Token: token, HTTP: newControlHTTPClient()}
}

func newControlHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The control API must reach the configured relay directly. Bypass local
	// proxy settings and force HTTP/1.1 so security software cannot reset an
	// HTTP/2 connection during enrollment. The relay protocol is HTTP/1.1 too.
	transport.Proxy = nil
	transport.ForceAttemptHTTP2 = false
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	transport.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	return &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 5 || request.URL.Host != via[0].URL.Host || (via[0].URL.Scheme == "https" && request.URL.Scheme != "https") {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

func (c *Client) ListNetworks() ([]Network, error) {
	var response struct {
		Networks []Network `json:"networks"`
	}
	if err := c.request(http.MethodGet, "/api/v1/networks", nil, &response); err != nil {
		return nil, err
	}
	return response.Networks, nil
}

func (c *Client) CreateNetwork(name, password, cidr string) (Network, error) {
	var response Network
	err := c.request(http.MethodPost, "/api/v1/networks", map[string]string{"name": name, "password": password, "cidr": cidr}, &response)
	return response, err
}

func (c *Client) JoinNetwork(networkID, name, password string) (Device, error) {
	var response Device
	err := c.request(http.MethodPost, "/api/v1/networks/"+networkID+"/join", map[string]string{"name": name, "password": password}, &response)
	return response, err
}

func (c *Client) JoinNetworkAs(networkID core.NetworkID, deviceID core.DeviceID, name, password string) (Device, error) {
	var response Device
	err := c.request(http.MethodPost, "/api/v1/networks/"+networkID.String()+"/join", map[string]string{
		"device_id": deviceID.String(),
		"name":      name,
		"password":  password,
	}, &response)
	return response, err
}

func (c *Client) RegisterDevice(request core.RegisterDeviceRequest) (RegisteredDevice, error) {
	var response RegisteredDevice
	err := c.request(http.MethodPost, "/api/v1/devices/register", request, &response)
	return response, err
}

func (c *Client) ListDevices(networkID core.NetworkID) ([]Device, error) {
	var response struct {
		Devices []Device `json:"devices"`
	}
	err := c.request(http.MethodGet, "/api/v1/networks/"+networkID.String()+"/devices", nil, &response)
	return response.Devices, err
}
func (c *Client) RemoveDevice(networkID core.NetworkID, deviceID core.DeviceID) error {
	return c.request(http.MethodDelete, "/api/v1/networks/"+networkID.String()+"/devices?id="+deviceID.String(), nil, nil)
}

func (c *Client) Heartbeat(deviceID core.DeviceID) (RegisteredDevice, error) {
	var response RegisteredDevice
	err := c.request(http.MethodPost, "/api/v1/devices/"+deviceID.String()+"/heartbeat", nil, &response)
	return response, err
}

func (c *Client) SetCandidates(networkID core.NetworkID, deviceID core.DeviceID, candidates []core.Candidate) (CandidateRecord, error) {
	var response CandidateRecord
	err := c.request(http.MethodPost, "/api/v1/networks/"+networkID.String()+"/devices/"+deviceID.String()+"/candidates", map[string]any{"candidates": candidates}, &response)
	return response, err
}

func (c *Client) GetCandidates(networkID core.NetworkID, deviceID core.DeviceID) (CandidateRecord, error) {
	var response CandidateRecord
	err := c.request(http.MethodGet, "/api/v1/networks/"+networkID.String()+"/devices/"+deviceID.String()+"/candidates", nil, &response)
	return response, err
}

func (c *Client) SubmitDiagnostics(networkID core.NetworkID, deviceID core.DeviceID, checks []DiagnosticCheck) (DiagnosticReport, error) {
	return c.SubmitDiagnosticsWithFRP(networkID, deviceID, checks, nil)
}

// SubmitDiagnosticsWithFRP submits one legacy checks batch together with an
// optional complete FRP diagnostic report. The report is sanitized client-side
// and again by the control plane before it is persisted.
func (c *Client) SubmitDiagnosticsWithFRP(networkID core.NetworkID, deviceID core.DeviceID, checks []DiagnosticCheck, frpReport json.RawMessage) (DiagnosticReport, error) {
	var response DiagnosticReport
	body := map[string]any{"checks": checks}
	if len(frpReport) > 0 {
		sanitized, err := diagreport.Sanitize(frpReport)
		if err != nil {
			return DiagnosticReport{}, err
		}
		body["frp_report"] = sanitized
	}
	err := c.request(http.MethodPost, "/api/v1/networks/"+networkID.String()+"/devices/"+deviceID.String()+"/diagnostics", body, &response)
	return response, err
}

func (c *Client) ListDiagnostics(networkID core.NetworkID, deviceID core.DeviceID) ([]DiagnosticReport, error) {
	var response struct {
		Reports []DiagnosticReport `json:"reports"`
	}
	err := c.request(http.MethodGet, "/api/v1/networks/"+networkID.String()+"/devices/"+deviceID.String()+"/diagnostics", nil, &response)
	return response.Reports, err
}

func (c *Client) CreateRelaySession(networkID core.NetworkID, source, target core.DeviceID, ttl time.Duration) (RelayTicket, error) {
	var response RelayTicket
	body := map[string]any{"network_id": networkID, "source_device_id": source, "target_device_id": target}
	if ttl > 0 {
		body["ttl_seconds"] = int(ttl / time.Second)
	}
	err := c.request(http.MethodPost, "/api/v1/relay/sessions", body, &response)
	return response, err
}

func (c *Client) request(method, path string, body any, target any) error {
	if c == nil || c.BaseURL == "" {
		return fmt.Errorf("server URL is required")
	}
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	retryable := requestRetryable(method, path)
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		err := c.doRequest(ctx, httpClient, method, path, encoded, body != nil, target)
		if err == nil {
			return nil
		}
		lastErr = err
		if attempt == 3 || !retryable || !requestErrorRetryable(ctx, err) {
			return err
		}
		if err := waitForRetry(ctx, c.retryDelayFor(attempt)); err != nil {
			return fmt.Errorf("%w: %w", err, lastErr)
		}
	}
	return lastErr
}

func (c *Client) doRequest(ctx context.Context, httpClient *http.Client, method, path string, encoded []byte, hasBody bool, target any) error {
	reader := &bytes.Reader{}
	if hasBody {
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return err
	}
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.AgentVersion != "" {
		req.Header.Set("X-Client-Version", c.AgentVersion)
	}
	if c.Token != "" {
		if strings.HasPrefix(c.Token, "member_") {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		} else {
			req.Header.Set("X-Admin-Token", c.Token)
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return &networkRequestError{err: err}
	}
	defer resp.Body.Close()
	serverVer := strings.TrimSpace(resp.Header.Get("X-Server-Version"))
	clientVer := strings.TrimSpace(c.AgentVersion)
	var envelope struct {
		Error string `json:"error"`
	}
	if resp.StatusCode == http.StatusUpgradeRequired {
		_ = json.NewDecoder(resp.Body).Decode(&envelope)
		if envelope.Error == "" {
			envelope.Error = resp.Status
		}
		return &VersionMismatchError{
			ServerVersion: serverVer,
			ClientVersion: clientVer,
			Message:       envelope.Error,
			StatusCode:    resp.StatusCode,
			httpErr:       &HTTPError{StatusCode: resp.StatusCode, Message: envelope.Error},
		}
	}
	if serverVer != "" && clientVer != "" {
		if err := core.MajorMinorCompatible(serverVer, clientVer); err != nil {
			return &VersionMismatchError{
				ServerVersion: serverVer,
				ClientVersion: clientVer,
				Message:       err.Error(),
			}
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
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

func (c *Client) streamingHTTPClient() *http.Client {
	base := c.HTTP
	if base == nil {
		base = http.DefaultClient
	}
	cloned := *base
	cloned.Timeout = 0
	return &cloned
}

func (c *Client) setAuthHeaders(req *http.Request) {
	if c.AgentVersion != "" {
		req.Header.Set("X-Client-Version", c.AgentVersion)
	}
	if c.Token != "" {
		if strings.HasPrefix(c.Token, "member_") {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		} else {
			req.Header.Set("X-Admin-Token", c.Token)
		}
	}
}

func requestRetryable(method, path string) bool {
	switch method {
	case http.MethodGet, http.MethodHead:
		return true
	case http.MethodPost:
		for _, suffix := range []string{"/heartbeat", "/candidates", "/forwarding", "/plugins"} {
			if strings.HasSuffix(path, suffix) {
				return true
			}
		}
	}
	return false
}

func requestErrorRetryable(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var networkError *networkRequestError
	if errors.As(err, &networkError) {
		return true
	}
	var response *HTTPError
	if !errors.As(err, &response) {
		return false
	}
	switch response.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (c *Client) retryDelayFor(attempt int) time.Duration {
	if c.retryDelay != nil {
		return c.retryDelay(attempt)
	}
	base := 250 * time.Millisecond
	if attempt > 1 {
		base = 750 * time.Millisecond
	}
	return time.Duration(float64(base) * (0.8 + rand.Float64()*0.4))
}

func waitForRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func (c *Client) CreateFRPLease(networkID, deviceID, serverID string, rules []frpauth.Rule) (frpauth.LeaseResponse, error) {
	var response frpauth.LeaseResponse
	body := struct {
		NetworkID string         `json:"network_id"`
		DeviceID  string         `json:"device_id"`
		ServerID  string         `json:"server_id"`
		Rules     []frpauth.Rule `json:"rules"`
	}{networkID, deviceID, serverID, rules}
	err := c.request(http.MethodPost, "/api/v1/frp/leases", body, &response)
	return response, err
}

func (c *Client) RenewFRPLease(leaseID string) (frpauth.LeaseResponse, error) {
	var response frpauth.LeaseResponse
	err := c.request(http.MethodPost, "/api/v1/frp/leases/"+leaseID+"/renew", nil, &response)
	return response, err
}

func (c *Client) FRPLeaseStatus(leaseID string) (frpauth.LeaseStatus, error) {
	var response frpauth.LeaseStatus
	err := c.request(http.MethodGet, "/api/v1/frp/leases/"+leaseID+"/status", nil, &response)
	return response, err
}

func (c *Client) RevokeFRPLease(leaseID string) error {
	return c.request(http.MethodDelete, "/api/v1/frp/leases/"+leaseID, nil, nil)
}

func (c *Client) ListFRPServices(networkID, deviceID string) ([]frpauth.ServiceResponse, error) {
	var response struct {
		Services []frpauth.ServiceResponse `json:"services"`
	}
	path := "/api/v1/frp/services?network_id=" + networkID + "&device_id=" + deviceID
	if err := c.request(http.MethodGet, path, nil, &response); err != nil {
		return nil, err
	}
	return response.Services, nil
}

func (c *Client) RequestFRPService(targetDeviceID, serviceID, protocol string, port int, description string, ttl time.Duration) (frpauth.ServiceResponse, error) {
	var response frpauth.ServiceResponse
	body := struct {
		TargetDeviceID string `json:"target_device_id"`
		ServiceID      string `json:"service_id,omitempty"`
		Protocol       string `json:"protocol"`
		Port           int    `json:"port"`
		Description    string `json:"description,omitempty"`
		TTLSeconds     int    `json:"ttl_seconds,omitempty"`
	}{
		TargetDeviceID: targetDeviceID, ServiceID: serviceID, Protocol: protocol, Port: port,
		Description: description, TTLSeconds: int(ttl / time.Second),
	}
	err := c.request(http.MethodPost, "/api/v1/frp/services/requests", body, &response)
	return response, err
}

func (c *Client) ListPendingFRPServices() ([]frpauth.ServiceResponse, error) {
	var response struct {
		Services []frpauth.ServiceResponse `json:"services"`
	}
	if err := c.request(http.MethodGet, "/api/v1/frp/services/pending", nil, &response); err != nil {
		return nil, err
	}
	return response.Services, nil
}

func (c *Client) ListRequestedFRPServices() ([]frpauth.ServiceResponse, error) {
	var response struct {
		Services []frpauth.ServiceResponse `json:"services"`
	}
	if err := c.request(http.MethodGet, "/api/v1/frp/services/requested", nil, &response); err != nil {
		return nil, err
	}
	return response.Services, nil
}

func (c *Client) ApproveFRPService(serviceID string) (frpauth.ServiceResponse, error) {
	var response frpauth.ServiceResponse
	err := c.request(http.MethodPost, "/api/v1/frp/services/"+serviceID+"/approve", nil, &response)
	return response, err
}

func (c *Client) DenyFRPService(serviceID string) (frpauth.ServiceResponse, error) {
	var response frpauth.ServiceResponse
	err := c.request(http.MethodPost, "/api/v1/frp/services/"+serviceID+"/deny", nil, &response)
	return response, err
}

type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

var DefaultFRPPortRange = PortRange{Start: 60000, End: 61000}

func (c *Client) HealthProbe(ctx context.Context) (time.Duration, error) {
	if c == nil || c.BaseURL == "" {
		return 0, fmt.Errorf("server URL is required")
	}
	if ctx == nil {
		ctx = c.Context
	}
	if ctx == nil {
		ctx = context.Background()
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/health", nil)
	if err != nil {
		return 0, err
	}
	started := time.Now()
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("health status %d", resp.StatusCode)
	}
	rtt := time.Since(started)
	if rtt <= 0 {
		rtt = time.Microsecond
	}
	return rtt, nil
}

func (c *Client) FRPCapabilities() (frpauth.Capabilities, error) {
	var response frpauth.Capabilities
	err := c.request(http.MethodGet, "/api/v1/frp/capabilities", nil, &response)
	return response, err
}

func (c *Client) FRPBootstrap() (FRPBootstrapConfig, error) {
	var response FRPBootstrapConfig
	err := c.request(http.MethodGet, "/api/v1/frp/bootstrap", nil, &response)
	return response, err
}

func (c *Client) FRPPortRange() (PortRange, error) {
	var response PortRange
	if err := c.request(http.MethodGet, "/api/v1/frp/port-range", nil, &response); err != nil {
		return DefaultFRPPortRange, err
	}
	if response.Start < 1 || response.End > 65535 || response.Start > response.End {
		return DefaultFRPPortRange, nil
	}
	return response, nil
}

func (c *Client) RevokeFRPServiceApproval(serviceID string) error {
	return c.request(http.MethodPost, "/api/v1/frp/services/"+serviceID+"/revoke", nil, nil)
}

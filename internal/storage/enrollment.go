package storage

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/private-radminlan/lanmesh/core"
)

type MemberCredential struct {
	NetworkID string `json:"network_id"`
	DeviceID  string `json:"device_id"`
}

// EnsurePrivateNetwork is an administrator startup operation. It preserves
// member addresses when the server restarts or its shared join code changes.
func (s *Store) EnsurePrivateNetwork(name, code, cidr string) (NetworkSummary, error) {
	if len(code) < 8 || len(code) > 256 {
		return NetworkSummary{}, errors.New("join code must be 8-256 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.data.PrivateNetworkID
	if id == "" {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 128 {
			return NetworkSummary{}, errors.New("invalid network name")
		}
		if cidr == "" {
			cidr = "10.240.0.0/24"
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 30 || !isPrivatePool(prefix.Masked()) {
			return NetworkSummary{}, errors.New("invalid IPv4 cidr")
		}
		id = newID("net")
		s.data.Networks[id] = Network{ID: id, Name: name, CIDR: prefix.Masked().String(), PasswordHash: hashPassword(code), CreatedAt: time.Now().UTC(), Devices: make(map[string]Device)}
	}
	n, ok := s.data.Networks[id]
	if !ok {
		return NetworkSummary{}, ErrNotFound
	}
	if !verifyPassword(code, n.PasswordHash) {
		n.PasswordHash = hashPassword(code)
	}
	s.data.Networks[id] = n
	s.data.PrivateNetworkID = id
	if err := s.persistLocked(); err != nil {
		return NetworkSummary{}, err
	}
	return summarize(n), nil
}

// EnrollPrivate issues a token scoped to one device in one network. The HTTP
// layer seals that token to the device's X25519 key before returning it.
func (s *Store) EnrollPrivate(req core.RegisterDeviceRequest, code string) (NetworkSummary, Device, string, error) {
	return s.enrollPrivate(req, code, false, true)
}

// EnrollPrivateWithAuth enforces under the store lock that an already
// registered device identity cannot be re-enrolled (or have its DisplayName
// overwritten) unless allowExistingIdentity is true (caller authenticated with
// the current member token, cryptographic proof-of-possession, or admin token).
func (s *Store) EnrollPrivateWithAuth(req core.RegisterDeviceRequest, code string, allowExistingIdentity bool) (NetworkSummary, Device, string, error) {
	return s.enrollPrivate(req, code, false, allowExistingIdentity)
}

// EnrollPrivateAsAdmin joins the private network without consuming the normal
// network join code. The caller must authenticate the configured admin token
// before calling this method.
func (s *Store) EnrollPrivateAsAdmin(req core.RegisterDeviceRequest) (NetworkSummary, Device, string, error) {
	return s.enrollPrivate(req, "", true, true)
}

// CredentialHash returns the SHA-256 hex digest used to key persisted member
// credentials, allowing callers to validate cached responses without retaining
// plaintext tokens.
func CredentialHash(token string) string {
	return credentialHash(token)
}

// HasActivePrivateMemberCredential reports whether deviceID currently holds at
// least one unrevoked member credential in the configured private network.
func (s *Store) HasActivePrivateMemberCredential(deviceID core.DeviceID) bool {
	if deviceID.Validate() != nil {
		return false
	}
	id := deviceID.String()
	s.mu.RLock()
	defer s.mu.RUnlock()
	netID := s.data.PrivateNetworkID
	if netID == "" {
		return false
	}
	for _, cred := range s.data.MemberCredentials {
		if cred.NetworkID == netID && cred.DeviceID == id {
			return true
		}
	}
	return false
}

// HasActivePrivateCredentialHash reports whether tokenHash still corresponds to
// an active, unblocked member credential for deviceID with matching publicKey
// in the configured private network.
func (s *Store) HasActivePrivateCredentialHash(deviceID core.DeviceID, publicKey, tokenHash string) bool {
	if deviceID.Validate() != nil || publicKey == "" || tokenHash == "" {
		return false
	}
	id := deviceID.String()
	s.mu.RLock()
	defer s.mu.RUnlock()
	netID := s.data.PrivateNetworkID
	if netID == "" {
		return false
	}
	n, ok := s.data.Networks[netID]
	if !ok {
		return false
	}
	registered, ok := s.data.Devices[id]
	if !ok || registered.Blocked || registered.Identity.WireGuardPublicKey != publicKey {
		return false
	}
	member, ok := n.Devices[id]
	if !ok || member.Blocked || member.PublicKey != publicKey {
		return false
	}
	cred, ok := s.data.MemberCredentials[tokenHash]
	return ok && cred.NetworkID == netID && cred.DeviceID == id
}

// IsPrivateDeviceBlocked reports whether deviceID is currently blocked either
// globally or in the configured private network.
func (s *Store) IsPrivateDeviceBlocked(deviceID core.DeviceID) bool {
	if deviceID.Validate() != nil {
		return false
	}
	id := deviceID.String()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if registered, ok := s.data.Devices[id]; ok && registered.Blocked {
		return true
	}
	if n, ok := s.data.Networks[s.data.PrivateNetworkID]; ok {
		if member, ok := n.Devices[id]; ok && member.Blocked {
			return true
		}
	}
	return false
}

// PrivateDeviceRegistration reports whether deviceID already has a registered
// control-plane identity or private-network slot, and returns its recorded
// WireGuard public key.
func (s *Store) PrivateDeviceRegistration(deviceID core.DeviceID) (string, bool) {
	if deviceID.Validate() != nil {
		return "", false
	}
	id := deviceID.String()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if registered, ok := s.data.Devices[id]; ok {
		return registered.Identity.WireGuardPublicKey, true
	}
	if n, ok := s.data.Networks[s.data.PrivateNetworkID]; ok {
		if member, ok := n.Devices[id]; ok {
			return member.PublicKey, true
		}
	}
	return "", false
}

// VerifyPrivateJoinCode checks whether code matches the active private network
// join code without issuing or mutating any credentials.
func (s *Store) VerifyPrivateJoinCode(code string) error {
	if len(code) > 256 {
		return ErrInvalidPassword
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.data.Networks[s.data.PrivateNetworkID]
	if !ok {
		return errors.New("private enrollment is disabled")
	}
	if !verifyPassword(code, n.PasswordHash) {
		return ErrInvalidPassword
	}
	return nil
}

func (s *Store) enrollPrivate(req core.RegisterDeviceRequest, code string, admin, allowExistingIdentity bool) (NetworkSummary, Device, string, error) {
	if err := req.Validate(); err != nil {
		return NetworkSummary{}, Device{}, "", err
	}
	if !admin && len(code) > 256 {
		return NetworkSummary{}, Device{}, "", ErrInvalidPassword
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Networks[s.data.PrivateNetworkID]
	if !ok {
		return NetworkSummary{}, Device{}, "", errors.New("private enrollment is disabled")
	}
	if !admin && !verifyPassword(code, n.PasswordHash) {
		return NetworkSummary{}, Device{}, "", ErrInvalidPassword
	}
	id := req.DeviceID.String()
	registered, regExists := s.data.Devices[id]
	if regExists && registered.Blocked {
		return NetworkSummary{}, Device{}, "", ErrBlocked
	}
	member, exists := n.Devices[id]
	if exists && member.Blocked {
		return NetworkSummary{}, Device{}, "", ErrBlocked
	}
	if regExists && registered.Identity.WireGuardPublicKey != req.WireGuardPublicKey {
		return NetworkSummary{}, Device{}, "", ErrConflict
	}
	if exists && member.PublicKey != "" && member.PublicKey != req.WireGuardPublicKey {
		return NetworkSummary{}, Device{}, "", ErrConflict
	}
	for other, d := range s.data.Devices {
		if other != id && d.Identity.WireGuardPublicKey == req.WireGuardPublicKey {
			return NetworkSummary{}, Device{}, "", ErrConflict
		}
	}
	if !admin && !allowExistingIdentity && (regExists || exists) {
		return NetworkSummary{}, Device{}, "", ErrConflict
	}
	now := time.Now().UTC()
	customName := strings.TrimSpace(req.DisplayName)
	if customName != "" {
		validName, err := validateMemberName(customName)
		if err != nil {
			return NetworkSummary{}, Device{}, "", err
		}
		customName = validName
	}
	if !exists {
		if len(n.Devices) >= 128 {
			return NetworkSummary{}, Device{}, "", ErrNetworkFull
		}
		ip, err := nextIP(n)
		if err != nil {
			return NetworkSummary{}, Device{}, "", err
		}
		off := false
		member = Device{ID: id, Name: customName, PublicKey: req.WireGuardPublicKey, VirtualIP: ip, JoinedAt: now, LastSeen: now, Forwarding: &off, InstalledPlugins: slices.Clone(registered.InstalledPlugins)}
		if member.Name == "" {
			member.Name = "TLAN Device"
		}
	} else if customName != "" {
		member.Name = customName
	}
	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		return NetworkSummary{}, Device{}, "", err
	}
	token := "member_" + base64.RawURLEncoding.EncodeToString(rawToken)
	if s.data.MemberCredentials == nil {
		s.data.MemberCredentials = make(map[string]MemberCredential)
	}
	for hash, credential := range s.data.MemberCredentials {
		if credential.NetworkID == n.ID && credential.DeviceID == id {
			delete(s.data.MemberCredentials, hash)
		}
	}
	s.data.MemberCredentials[credentialHash(token)] = MemberCredential{NetworkID: n.ID, DeviceID: id}
	if !regExists {
		registered = RegisteredDevice{Identity: core.DeviceIdentity{DeviceID: req.DeviceID, WireGuardPublicKey: req.WireGuardPublicKey}, CreatedAt: now}
	}
	registered.DisplayName = member.Name
	s.data.Devices[id] = registered
	n.Devices[id] = member
	s.data.Networks[n.ID] = n
	if err := s.persistLocked(); err != nil {
		return NetworkSummary{}, Device{}, "", err
	}
	return summarize(n), cloneDevice(member), token, nil
}
func credentialHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
func (s *Store) AuthenticateMember(token string) (MemberCredential, bool) {
	if !strings.HasPrefix(token, "member_") || len(token) > 128 {
		return MemberCredential{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.data.MemberCredentials[credentialHash(token)]
	if !ok {
		return c, false
	}
	n, ok := s.data.Networks[c.NetworkID]
	if !ok {
		return c, false
	}
	member, ok := n.Devices[c.DeviceID]
	if !ok || member.Blocked {
		return c, false
	}
	if registered, ok := s.data.Devices[c.DeviceID]; ok && registered.Blocked {
		return c, false
	}
	return c, ok
}
func (s *Store) NetworkSummary(id string) (NetworkSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.data.Networks[id]
	if !ok {
		return NetworkSummary{}, ErrNotFound
	}
	return summarize(n), nil
}
func (s *Store) SetForwarding(nid, did string, enabled bool) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.data.Networks[nid]
	if !ok {
		return Device{}, ErrNotFound
	}
	m, ok := n.Devices[did]
	if !ok {
		return Device{}, ErrNotFound
	}
	m.Forwarding = &enabled
	m.Online = enabled
	m.LastSeen = time.Now().UTC()
	n.Devices[did] = m
	s.data.Networks[nid] = n
	if err := s.persistLocked(); err != nil {
		return Device{}, err
	}
	return cloneDevice(m), nil
}

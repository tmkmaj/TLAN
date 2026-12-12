package core

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RegisterDeviceRequest is sent over the authenticated control connection.
// Device private keys are never part of this request.
type RegisterDeviceRequest struct {
	DeviceID           DeviceID `json:"device_id"`
	WireGuardPublicKey string   `json:"wireguard_public_key"`
	SigningPublicKey   string   `json:"signing_public_key,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
}

func (r RegisterDeviceRequest) Validate() error {
	identity := DeviceIdentity{DeviceID: r.DeviceID, WireGuardPublicKey: r.WireGuardPublicKey, SigningPublicKey: r.SigningPublicKey}
	if err := identity.Validate(); err != nil {
		return err
	}
	if len(r.DisplayName) > 128 {
		return errors.New("display name is too long")
	}
	return nil
}

type RegisterDeviceResponse struct {
	Identity  DeviceIdentity `json:"identity"`
	CreatedAt time.Time      `json:"created_at"`
}

type JoinNetworkRequest struct {
	NetworkID   NetworkID `json:"network_id"`
	DeviceID    DeviceID  `json:"device_id"`
	Password    string    `json:"password"`
	InviteToken string    `json:"invite_token,omitempty"`
}

func (r JoinNetworkRequest) Validate() error {
	if err := r.NetworkID.Validate(); err != nil {
		return err
	}
	if err := r.DeviceID.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(r.Password) == "" && strings.TrimSpace(r.InviteToken) == "" {
		return errors.New("password or invite token is required")
	}
	return nil
}

type JoinNetworkResponse struct {
	Member    NetworkMember   `json:"member"`
	Peers     []NetworkMember `json:"peers"`
	ExpiresAt time.Time       `json:"expires_at,omitempty"`
}

type SignalOffer struct {
	SessionID  string      `json:"session_id"`
	From       DeviceID    `json:"from"`
	To         DeviceID    `json:"to"`
	Candidates []Candidate `json:"candidates"`
	CreatedAt  time.Time   `json:"created_at"`
	ExpiresAt  time.Time   `json:"expires_at"`
}

func (o SignalOffer) Validate(now time.Time) error {
	if o.SessionID == "" || len(o.SessionID) > 128 {
		return errors.New("signal session ID is required")
	}
	if err := o.From.Validate(); err != nil {
		return err
	}
	if err := o.To.Validate(); err != nil {
		return err
	}
	if o.From == o.To {
		return errors.New("signal endpoints must differ")
	}
	if len(o.Candidates) == 0 {
		return errors.New("signal offer requires candidates")
	}
	for _, candidate := range o.Candidates {
		if err := candidate.Validate(); err != nil {
			return err
		}
	}
	if !o.ExpiresAt.After(now) {
		return errors.New("signal offer is expired")
	}
	return nil
}

type PeerSnapshot struct {
	NetworkID NetworkID       `json:"network_id"`
	Members   []NetworkMember `json:"members"`
	Revision  uint64          `json:"revision"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// EnrollmentChallenge is issued by the control server so a previously
// registered device can prove possession of its X25519 identity private key
// before re-enrolling without an active member token (e.g. after being kicked).
type EnrollmentChallenge struct {
	ChallengeID     string `json:"challenge_id"`
	ServerPublicKey string `json:"server_public_key"`
	Nonce           string `json:"nonce"`
}

// EnrollmentProof carries the HMAC-SHA256 proof derived from X25519 ECDH
// between the device's registered private key and the challenge's ephemeral
// server public key.
type EnrollmentProof struct {
	ChallengeID string `json:"challenge_id"`
	Response    string `json:"response"`
}

// NewEnrollmentChallenge creates a single-use X25519 proof-of-possession
// challenge bound to deviceID and devicePublicKey, returning the public
// challenge and the derived 32-byte server verification key.
func NewEnrollmentChallenge(deviceID DeviceID, devicePublicKey string) (EnrollmentChallenge, []byte, error) {
	if err := deviceID.Validate(); err != nil {
		return EnrollmentChallenge{}, nil, err
	}
	if err := ValidateWireGuardPublicKey(devicePublicKey); err != nil {
		return EnrollmentChallenge{}, nil, fmt.Errorf("wireguard public key: %w", err)
	}
	devPubBytes, err := base64.StdEncoding.DecodeString(devicePublicKey)
	if err != nil {
		return EnrollmentChallenge{}, nil, err
	}
	devPub, err := ecdh.X25519().NewPublicKey(devPubBytes)
	if err != nil {
		return EnrollmentChallenge{}, nil, err
	}
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return EnrollmentChallenge{}, nil, err
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return EnrollmentChallenge{}, nil, err
	}
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return EnrollmentChallenge{}, nil, err
	}
	shared, err := srvPriv.ECDH(devPub)
	if err != nil {
		return EnrollmentChallenge{}, nil, err
	}
	srvPubBytes := srvPriv.PublicKey().Bytes()
	popKey := deriveEnrollmentPoPKey(shared, nonceBytes[:], deviceID.String(), devPubBytes, srvPubBytes)
	return EnrollmentChallenge{
		ChallengeID:     "chal_" + hex.EncodeToString(idBytes[:]),
		ServerPublicKey: base64.StdEncoding.EncodeToString(srvPubBytes),
		Nonce:           base64.StdEncoding.EncodeToString(nonceBytes[:]),
	}, popKey, nil
}

// ComputeEnrollmentProof computes the device-side proof-of-possession for an
// EnrollmentChallenge using the device's local X25519 private key. The proof
// authenticates challenge_id, device_id, wireguard_public_key, and display_name.
func ComputeEnrollmentProof(privateKey string, req RegisterDeviceRequest, challenge EnrollmentChallenge) (EnrollmentProof, error) {
	if err := req.Validate(); err != nil {
		return EnrollmentProof{}, err
	}
	if strings.TrimSpace(challenge.ChallengeID) == "" {
		return EnrollmentProof{}, errors.New("challenge_id is required")
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKey))
	if err != nil || len(privBytes) != 32 {
		return EnrollmentProof{}, errors.New("invalid device private key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return EnrollmentProof{}, errors.New("invalid device private key")
	}
	devPubBytes := priv.PublicKey().Bytes()
	if base64.StdEncoding.EncodeToString(devPubBytes) != req.WireGuardPublicKey {
		return EnrollmentProof{}, errors.New("device private key does not match request public key")
	}
	srvPubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(challenge.ServerPublicKey))
	if err != nil || len(srvPubBytes) != 32 {
		return EnrollmentProof{}, errors.New("invalid challenge server public key")
	}
	srvPub, err := ecdh.X25519().NewPublicKey(srvPubBytes)
	if err != nil {
		return EnrollmentProof{}, errors.New("invalid challenge server public key")
	}
	nonceBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(challenge.Nonce))
	if err != nil || len(nonceBytes) != 32 {
		return EnrollmentProof{}, errors.New("invalid challenge nonce")
	}
	shared, err := priv.ECDH(srvPub)
	if err != nil {
		return EnrollmentProof{}, err
	}
	popKey := deriveEnrollmentPoPKey(shared, nonceBytes, req.DeviceID.String(), devPubBytes, srvPubBytes)
	tag := computeEnrollmentProofTag(popKey, challenge.ChallengeID, req)
	return EnrollmentProof{
		ChallengeID: challenge.ChallengeID,
		Response:    base64.StdEncoding.EncodeToString(tag),
	}, nil
}

// VerifyEnrollmentProof checks proof against the server's pre-derived popKey
// and enrollment request fields in constant time.
func VerifyEnrollmentProof(popKey []byte, req RegisterDeviceRequest, proof EnrollmentProof) bool {
	if len(popKey) != sha256.Size || strings.TrimSpace(proof.ChallengeID) == "" || strings.TrimSpace(proof.Response) == "" {
		return false
	}
	got, err := base64.StdEncoding.DecodeString(strings.TrimSpace(proof.Response))
	if err != nil || len(got) != sha256.Size {
		return false
	}
	expected := computeEnrollmentProofTag(popKey, proof.ChallengeID, req)
	return subtle.ConstantTimeCompare(got, expected) == 1
}

// deriveEnrollmentPoPKey applies RFC 5869 HKDF-SHA256 (Extract + single-block Expand).
func deriveEnrollmentPoPKey(shared, nonce []byte, deviceID string, devPub, srvPub []byte) []byte {
	extract := hmac.New(sha256.New, nonce)
	extract.Write(shared)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write([]byte("TLAN-enroll-pop-v1"))
	writeLenPrefixed(expand, []byte(deviceID))
	writeLenPrefixed(expand, devPub)
	writeLenPrefixed(expand, srvPub)
	expand.Write([]byte{0x01})
	return expand.Sum(nil)
}

func computeEnrollmentProofTag(popKey []byte, challengeID string, req RegisterDeviceRequest) []byte {
	mac := hmac.New(sha256.New, popKey)
	mac.Write([]byte("TLAN-enroll-proof-v1"))
	writeLenPrefixed(mac, []byte(strings.TrimSpace(challengeID)))
	writeLenPrefixed(mac, []byte(req.DeviceID.String()))
	writeLenPrefixed(mac, []byte(req.WireGuardPublicKey))
	writeLenPrefixed(mac, []byte(strings.TrimSpace(req.DisplayName)))
	return mac.Sum(nil)
}

func writeLenPrefixed(w interface{ Write([]byte) (int, error) }, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write(data)
}

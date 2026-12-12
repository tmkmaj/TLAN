package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/clientidentity"
	"github.com/private-radminlan/lanmesh/internal/network"
	"github.com/private-radminlan/lanmesh/internal/storage"
)

func TestPrivatePasscodeMembershipAndPowerPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	n, err := store.EnsurePrivateNetwork("Friends", "friends-secret-code", "10.245.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	broker := network.NewRelayBroker(2048)
	defer broker.Close()
	server := httptest.NewServer((&Server{Store: store, AdminToken: "administrator-only", Relay: broker}).Handler())
	defer server.Close()
	identities := make([]clientidentity.Identity, 2)
	apis := make([]*clientapi.Client, 2)
	members := make([]clientapi.Membership, 2)
	for i := range identities {
		identities[i], err = clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "id.json"))
		if err != nil {
			t.Fatal(err)
		}
		apis[i] = clientapi.New(server.URL, "")
		members[i], err = apis[i].Enroll("friends-secret-code", identities[i].RegisterRequest(), identities[i].PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		apis[i].Token = members[i].Token
		if members[i].Network.ID != n.ID || members[i].Member.VirtualIP == "" {
			t.Fatal("enrollment incomplete")
		}
	}
	if _, err = clientapi.New(server.URL, "").Enroll("wrong-code", identities[0].RegisterRequest(), identities[0].PrivateKey); err == nil {
		t.Fatal("wrong passcode accepted")
	}
	if _, err = apis[0].CreateNetwork("forbidden", "password", "10.246.0.0/24"); err == nil {
		t.Fatal("member created admin network")
	}
	if _, err = apis[0].ListNetworks(); err == nil {
		t.Fatal("member enumerated all networks")
	}
	if _, err = apis[0].Heartbeat(identities[1].DeviceID); err == nil {
		t.Fatal("member changed another member heartbeat")
	}
	if _, err = apis[0].SetForwarding(core.NetworkID(n.ID), identities[1].DeviceID, true); err == nil {
		t.Fatal("member changed another member power")
	}
	if err = apis[0].RemoveDevice(core.NetworkID(n.ID), identities[1].DeviceID); err == nil {
		t.Fatal("member removed another member")
	}
	if _, err = apis[0].SetForwarding(core.NetworkID(n.ID), identities[0].DeviceID, true); err != nil {
		t.Fatal(err)
	}
	list, err := apis[1].ListDevices(core.NetworkID(n.ID))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		if d.ID == identities[0].DeviceID.String() && !d.Online {
			t.Fatal("power on was not visible")
		}
		if d.ID == identities[1].DeviceID.String() && d.Online {
			t.Fatal("joined but powered off member appeared online")
		}
	}
	if _, err = apis[0].SetForwarding(core.NetworkID(n.ID), identities[0].DeviceID, false); err != nil {
		t.Fatal(err)
	}
	if _, err = apis[0].Heartbeat(identities[0].DeviceID); err != nil {
		t.Fatal(err)
	}
	list, err = apis[1].ListDevices(core.NetworkID(n.ID))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list {
		if d.ID == identities[0].DeviceID.String() && d.Online {
			t.Fatal("heartbeat re-enabled disabled forwarding")
		}
	}
	// The same passcode cannot be used as an API administrator credential.
	if _, err = clientapi.New(server.URL, "friends-secret-code").ListNetworks(); err == nil {
		t.Fatal("join code accepted as administrator token")
	}
	// Both scoped credentials can obtain and attach their side of a relay.
	ticket, err := apis[0].CreateRelaySession(core.NetworkID(n.ID), identities[0].DeviceID, identities[1].DeviceID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = apis[0].CreateRelaySession(core.NetworkID(n.ID), identities[1].DeviceID, identities[0].DeviceID, time.Minute); err == nil {
		t.Fatal("member impersonated relay source")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	relayTicket := network.RelayTicket{SessionID: ticket.SessionID, Source: ticket.Source, Target: ticket.Target, Secret: ticket.Secret, ExpiresAt: ticket.ExpiresAt}
	if connection, err := network.DialHTTPRelay(ctx, server.URL, apis[0].Token, relayTicket, identities[1].DeviceID); err == nil {
		connection.Close()
		t.Fatal("member impersonated relay endpoint")
	}
	ticketB, err := apis[1].CreateRelaySession(core.NetworkID(n.ID), identities[1].DeviceID, identities[0].DeviceID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if ticketB.SessionID != ticket.SessionID || ticketB.Secret == ticket.Secret {
		t.Fatalf("expected the cached session with a distinct endpoint secret: %+v", ticketB)
	}
	relayTicketB := network.RelayTicket{SessionID: ticketB.SessionID, Source: ticketB.Source, Target: ticketB.Target, Secret: ticketB.Secret, ExpiresAt: ticketB.ExpiresAt}
	c1, err := network.DialHTTPRelay(ctx, server.URL, apis[0].Token, relayTicket, identities[0].DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := network.DialHTTPRelay(ctx, server.URL, apis[1].Token, relayTicketB, identities[1].DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if err = c1.Send([]byte("encrypted-test-data")); err != nil {
		t.Fatal(err)
	}
	packet, err := c2.ReceivePacket()
	if err != nil || string(packet) != "encrypted-test-data" {
		t.Fatal("scoped relay failed")
	}
	// Credential is persisted hashed, survives restart and keeps the same IP.
	reopened, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.AuthenticateMember(apis[0].Token); !ok {
		t.Fatal("member credential lost on restart")
	}
	n2, err := reopened.EnsurePrivateNetwork("Friends", "new-friends-code", "10.245.0.0/24")
	if err != nil || n2.ID != n.ID {
		t.Fatal("server restart changed network")
	}
	m, err := apis[0].Session()
	if err != nil || m.Member.VirtualIP != members[0].Member.VirtualIP {
		t.Fatal("stable IP/session lost")
	}
	if err = apis[0].RemoveDevice(core.NetworkID(n.ID), identities[0].DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, err = apis[0].Session(); err == nil {
		t.Fatal("removed member credential remains active")
	}
}

func TestEnrollmentResponseDoesNotContainPlainCredentialAndLimitsAttempts(t *testing.T) {
	store, _ := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	store.EnsurePrivateNetwork("test", "passcode-test", "10.245.0.0/24")
	identity, _ := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "id.json"))
	service := &Server{Store: store, AdminToken: "admin"}
	body, _ := json.Marshal(map[string]any{"code": "passcode-test", "device": identity.RegisterRequest()})
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/enroll", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1000"
	service.Handler().ServeHTTP(recorder, req)
	if recorder.Code != http.StatusCreated || strings.Contains(recorder.Body.String(), "member_") || strings.Contains(recorder.Body.String(), "passcode-test") {
		t.Fatal("enrollment exposed plain credential or failed")
	}
	for i := 0; i < 12; i++ {
		service.allowEnrollment(req)
	}
	if service.allowEnrollment(req) {
		t.Fatal("join attempts were not bounded")
	}
}

func TestMemberCannotReenrollActiveDeviceWithoutToken(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsurePrivateNetwork("test", "passcode-test", "10.245.0.0/24"); err != nil {
		t.Fatal(err)
	}
	identity, err := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "id.json"))
	if err != nil {
		t.Fatal(err)
	}
	service := &Server{Store: store, AdminToken: "admin"}
	server := httptest.NewServer(service.Handler())
	defer server.Close()

	// Initial enrollment succeeds and yields a valid member credential.
	resp, err := clientapi.New(server.URL, "").Enroll("passcode-test", identity.RegisterRequest(), identity.PrivateKey)
	if err != nil {
		t.Fatalf("initial enroll failed: %v", err)
	}
	memberToken := resp.Token

	// Another client knowing only the shared join code must not hijack an active DeviceID without its token.
	attackerBody, _ := json.Marshal(map[string]any{"code": "passcode-test", "device": identity.RegisterRequest()})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(attackerBody))
	req.RemoteAddr = "127.0.0.1:2000"
	rec := httptest.NewRecorder()
	service.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unauthenticated re-enroll status = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}

	// Re-enrolling the same DeviceID with its current member token succeeds.
	reqAuth := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(attackerBody))
	reqAuth.RemoteAddr = "127.0.0.1:2001"
	reqAuth.Header.Set("Authorization", "Bearer "+memberToken)
	recAuth := httptest.NewRecorder()
	service.Handler().ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusCreated {
		t.Fatalf("authenticated re-enroll status = %d, want 201 (%s)", recAuth.Code, recAuth.Body.String())
	}
}

func TestEnrollIdempotencyKeyRecoversDroppedResponseWithout409(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsurePrivateNetwork("test", "passcode-test", "10.245.0.0/24"); err != nil {
		t.Fatal(err)
	}
	identity, err := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "id.json"))
	if err != nil {
		t.Fatal(err)
	}
	service := &Server{Store: store, AdminToken: "admin"}
	server := httptest.NewServer(service.Handler())
	defer server.Close()

	key := clientapi.NewIdempotencyKey()
	first, err := clientapi.New(server.URL, "").EnrollWithIdempotencyKey("passcode-test", identity.RegisterRequest(), identity.PrivateKey, key)
	if err != nil {
		t.Fatalf("initial enroll failed: %v", err)
	}
	retry, err := clientapi.New(server.URL, "").EnrollWithIdempotencyKey("passcode-test", identity.RegisterRequest(), identity.PrivateKey, key)
	if err != nil {
		t.Fatalf("idempotent enroll retry failed: %v", err)
	}
	if retry.Token != first.Token || retry.Member.VirtualIP != first.Member.VirtualIP {
		t.Fatalf("idempotent retry returned different membership: first=%+v retry=%+v", first, retry)
	}
	// Wrong code must return 401 rather than leaking device enrollment state via 409.
	if _, err := clientapi.New(server.URL, "").EnrollWithIdempotencyKey("wrong-code", identity.RegisterRequest(), identity.PrivateKey, key); err == nil || !strings.Contains(err.Error(), "invalid network password") {
		t.Fatalf("wrong join code err = %v, want invalid network password", err)
	}
}

func TestEnrollIdempotencyCacheRejectsRevokedKickedBannedDeletedAndKeyChange(t *testing.T) {
	newEnv := func(t *testing.T) (*storage.Store, *Server, *httptest.Server, storage.NetworkSummary, clientidentity.Identity) {
		t.Helper()
		store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		netSummary, err := store.EnsurePrivateNetwork("test", "passcode-test", "10.245.0.0/24")
		if err != nil {
			t.Fatal(err)
		}
		id, err := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "id.json"))
		if err != nil {
			t.Fatal(err)
		}
		id.DisplayName = "Alice"
		svc := &Server{Store: store, AdminToken: "admin-secret-token"}
		ts := httptest.NewServer(svc.Handler())
		t.Cleanup(ts.Close)
		return store, svc, ts, netSummary, id
	}

	rawEnroll := func(t *testing.T, tsURL, code string, dev core.RegisterDeviceRequest, key, headerKey string) *http.Response {
		t.Helper()
		payload := map[string]any{"code": code, "device": dev}
		if key != "" {
			payload["idempotency_key"] = key
		}
		body, _ := json.Marshal(payload)
		req, err := http.NewRequest(http.MethodPost, tsURL+"/api/v1/enroll", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if headerKey != "" {
			req.Header.Set("X-Idempotency-Key", headerKey)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	t.Run("kick_invalidates_cache_and_rejects_raw_replay", func(t *testing.T) {
		_, _, ts, _, id := newEnv(t)
		key := "enr_kick_key_1"
		first, err := clientapi.New(ts.URL, "").EnrollWithIdempotencyKey("passcode-test", id.RegisterRequest(), id.PrivateKey, key)
		if err != nil {
			t.Fatalf("initial enroll: %v", err)
		}
		kickReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/members/"+id.DeviceID.String()+"/kick", nil)
		kickReq.Header.Set("X-Admin-Token", "admin-secret-token")
		kickResp, err := http.DefaultClient.Do(kickReq)
		if err != nil || kickResp.StatusCode != http.StatusOK {
			t.Fatalf("kick status=%v err=%v", kickResp, err)
		}
		kickResp.Body.Close()

		// Replaying same idempotency key without PoP/token must NOT return 201 + revoked token.
		replay := rawEnroll(t, ts.URL, "passcode-test", id.RegisterRequest(), key, "")
		defer replay.Body.Close()
		if replay.StatusCode != http.StatusConflict {
			t.Fatalf("replay after kick status = %d, want 409", replay.StatusCode)
		}
		if _, err := clientapi.New(ts.URL, first.Token).Session(); err == nil {
			t.Fatal("revoked token still accepted by /api/v1/session")
		}
	})

	t.Run("direct_store_revoke_rejected_on_lookup", func(t *testing.T) {
		store, _, ts, netSummary, id := newEnv(t)
		key := "enr_direct_revoke"
		if _, err := clientapi.New(ts.URL, "").EnrollWithIdempotencyKey("passcode-test", id.RegisterRequest(), id.PrivateKey, key); err != nil {
			t.Fatal(err)
		}
		// Revoke directly on Store without going through admin HTTP endpoint.
		if err := store.RevokeMemberCredentials(netSummary.ID, id.DeviceID.String()); err != nil {
			t.Fatal(err)
		}
		replay := rawEnroll(t, ts.URL, "passcode-test", id.RegisterRequest(), key, "")
		defer replay.Body.Close()
		if replay.StatusCode != http.StatusConflict {
			t.Fatalf("replay after direct store revoke status = %d, want 409", replay.StatusCode)
		}
	})

	t.Run("ban_rejects_replay_with_400_blocked", func(t *testing.T) {
		_, _, ts, _, id := newEnv(t)
		key := "enr_ban_key_1"
		// Test X-Idempotency-Key header path too.
		firstResp := rawEnroll(t, ts.URL, "passcode-test", id.RegisterRequest(), "", key)
		firstResp.Body.Close()
		if firstResp.StatusCode != http.StatusCreated {
			t.Fatalf("initial header-idempotency enroll status = %d, want 201", firstResp.StatusCode)
		}
		banReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/members/"+id.DeviceID.String()+"/ban", nil)
		banReq.Header.Set("X-Admin-Token", "admin-secret-token")
		banResp, err := http.DefaultClient.Do(banReq)
		if err != nil || banResp.StatusCode != http.StatusOK {
			t.Fatalf("ban failed: resp=%v err=%v", banResp, err)
		}
		banResp.Body.Close()

		replay := rawEnroll(t, ts.URL, "passcode-test", id.RegisterRequest(), "", key)
		defer replay.Body.Close()
		if replay.StatusCode != http.StatusBadRequest {
			t.Fatalf("replay after ban status = %d, want 400", replay.StatusCode)
		}
		// Even a legitimate client with private key must stay blocked after ban.
		if _, err := clientapi.New(ts.URL, "").EnrollWithIdempotencyKey("passcode-test", id.RegisterRequest(), id.PrivateKey, key); err == nil || !strings.Contains(err.Error(), "blocked") {
			t.Fatalf("banned client re-enroll err = %v, want blocked error", err)
		}
	})

	t.Run("delete_invalidates_cache", func(t *testing.T) {
		_, _, ts, netSummary, id := newEnv(t)
		key := "enr_delete_key_1"
		if _, err := clientapi.New(ts.URL, "").EnrollWithIdempotencyKey("passcode-test", id.RegisterRequest(), id.PrivateKey, key); err != nil {
			t.Fatal(err)
		}
		delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/networks/"+netSummary.ID+"/devices?id="+id.DeviceID.String(), nil)
		delReq.Header.Set("X-Admin-Token", "admin-secret-token")
		delResp, err := http.DefaultClient.Do(delReq)
		if err != nil || delResp.StatusCode != http.StatusNoContent {
			t.Fatalf("delete failed: resp=%v err=%v", delResp, err)
		}
		delResp.Body.Close()

		replay := rawEnroll(t, ts.URL, "passcode-test", id.RegisterRequest(), key, "")
		defer replay.Body.Close()
		if replay.StatusCode != http.StatusConflict {
			t.Fatalf("replay after delete status = %d, want 409", replay.StatusCode)
		}
	})

	t.Run("mismatched_public_key_does_not_replay_cached_envelope", func(t *testing.T) {
		_, _, ts, _, id := newEnv(t)
		otherID, err := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "other.json"))
		if err != nil {
			t.Fatal(err)
		}
		key := "enr_pubkey_mismatch"
		if _, err := clientapi.New(ts.URL, "").EnrollWithIdempotencyKey("passcode-test", id.RegisterRequest(), id.PrivateKey, key); err != nil {
			t.Fatal(err)
		}
		rotatedReq := id.RegisterRequest()
		rotatedReq.WireGuardPublicKey = otherID.PublicKey
		replay := rawEnroll(t, ts.URL, "passcode-test", rotatedReq, key, "")
		defer replay.Body.Close()
		if replay.StatusCode != http.StatusConflict {
			t.Fatalf("replay with different public key status = %d, want 409", replay.StatusCode)
		}
	})
}

func TestKickedMemberCannotBeHijackedAndRecoversViaX25519PoP(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	netSummary, err := store.EnsurePrivateNetwork("test", "shared-join-code", "10.245.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	service := &Server{Store: store, AdminToken: "admin-secret-token"}
	ts := httptest.NewServer(service.Handler())
	defer ts.Close()

	alice, err := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "alice.json"))
	if err != nil {
		t.Fatal(err)
	}
	alice.DisplayName = "Alice"
	bob, err := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "bob.json"))
	if err != nil {
		t.Fatal(err)
	}
	bob.DisplayName = "Bob"

	aliceInitial, err := clientapi.New(ts.URL, "").Enroll("shared-join-code", alice.RegisterRequest(), alice.PrivateKey)
	if err != nil {
		t.Fatalf("alice initial enroll: %v", err)
	}
	bobInitial, err := clientapi.New(ts.URL, "").Enroll("shared-join-code", bob.RegisterRequest(), bob.PrivateKey)
	if err != nil {
		t.Fatalf("bob initial enroll: %v", err)
	}

	// Bob sees Alice's device_id and public_key via member device listing.
	devices, err := clientapi.New(ts.URL, bobInitial.Token).ListDevices(core.NetworkID(netSummary.ID))
	if err != nil || len(devices) != 2 {
		t.Fatalf("list devices = %+v, err=%v", devices, err)
	}

	// Admin kicks Alice.
	kickReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/members/"+alice.DeviceID.String()+"/kick", nil)
	kickReq.Header.Set("X-Admin-Token", "admin-secret-token")
	kickResp, err := http.DefaultClient.Do(kickReq)
	if err != nil || kickResp.StatusCode != http.StatusOK {
		t.Fatalf("kick alice failed: resp=%v err=%v", kickResp, err)
	}
	kickResp.Body.Close()

	// 1) Attacker Bob tries raw enroll using join code + Alice's device_id + Alice's public_key + fake display name.
	hijackReq := core.RegisterDeviceRequest{
		DeviceID:           alice.DeviceID,
		WireGuardPublicKey: alice.PublicKey,
		DisplayName:        "HijackedByBob",
	}
	hijackBody, _ := json.Marshal(map[string]any{"code": "shared-join-code", "device": hijackReq})
	resp, err := http.Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(hijackBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unauthenticated hijack of kicked device status = %d, want 409", resp.StatusCode)
	}
	if store.HasActivePrivateMemberCredential(alice.DeviceID) {
		t.Fatal("attacker created an active credential in Alice's slot")
	}
	// Verify Alice's display name was NOT overwritten.
	afterHijack, _ := store.ListDevices(netSummary.ID)
	for _, d := range afterHijack {
		if d.ID == alice.DeviceID.String() && d.Name != "Alice" {
			t.Fatalf("Alice's display name was overwritten to %q", d.Name)
		}
	}

	// 2) Attacker Bob requests a challenge for Alice and tries submitting a forged proof (or Bob's key).
	chalBody, _ := json.Marshal(map[string]any{"code": "shared-join-code", "device": hijackReq})
	chalResp, err := http.Post(ts.URL+"/api/v1/enroll/challenge", "application/json", bytes.NewReader(chalBody))
	if err != nil {
		t.Fatal(err)
	}
	var chal core.EnrollmentChallenge
	if err := json.NewDecoder(chalResp.Body).Decode(&chal); err != nil {
		t.Fatal(err)
	}
	chalResp.Body.Close()
	forgedBody, _ := json.Marshal(map[string]any{
		"code":   "shared-join-code",
		"device": hijackReq,
		"proof":  core.EnrollmentProof{ChallengeID: chal.ChallengeID, Response: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	})
	forgedResp, err := http.Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(forgedBody))
	if err != nil {
		t.Fatal(err)
	}
	forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusConflict {
		t.Fatalf("forged PoP status = %d, want 409", forgedResp.StatusCode)
	}

	// 3) Tampering DisplayName after Alice computes a valid proof must also be rejected,
	//    and the challenge is consumed single-use.
	chalResp2, err := http.Post(ts.URL+"/api/v1/enroll/challenge", "application/json", bytes.NewReader(chalBody))
	if err != nil {
		t.Fatal(err)
	}
	var chal2 core.EnrollmentChallenge
	if err := json.NewDecoder(chalResp2.Body).Decode(&chal2); err != nil {
		t.Fatal(err)
	}
	chalResp2.Body.Close()
	validProofForAlice, err := core.ComputeEnrollmentProof(alice.PrivateKey, alice.RegisterRequest(), chal2)
	if err != nil {
		t.Fatalf("ComputeEnrollmentProof: %v", err)
	}
	tamperedBody, _ := json.Marshal(map[string]any{
		"code":   "shared-join-code",
		"device": hijackReq, // DisplayName differs from "Alice"
		"proof":  validProofForAlice,
	})
	tamperedResp, err := http.Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(tamperedBody))
	if err != nil {
		t.Fatal(err)
	}
	tamperedResp.Body.Close()
	if tamperedResp.StatusCode != http.StatusConflict {
		t.Fatalf("display-name tampered proof status = %d, want 409", tamperedResp.StatusCode)
	}
	// Replaying the consumed challenge even with Alice's exact request must fail.
	replayConsumedBody, _ := json.Marshal(map[string]any{
		"code":   "shared-join-code",
		"device": alice.RegisterRequest(),
		"proof":  validProofForAlice,
	})
	replayConsumedResp, err := http.Post(ts.URL+"/api/v1/enroll", "application/json", bytes.NewReader(replayConsumedBody))
	if err != nil {
		t.Fatal(err)
	}
	replayConsumedResp.Body.Close()
	if replayConsumedResp.StatusCode != http.StatusConflict {
		t.Fatalf("replayed single-use proof status = %d, want 409", replayConsumedResp.StatusCode)
	}

	// 4) Legitimate Alice (with her X25519 private key, no active token) recovers seamlessly via clientapi.Enroll!
	// Use a fresh Server instance sharing the same Store so the test isn't tripped by the 12/min loopback rate limit.
	service2 := &Server{Store: store, AdminToken: "admin-secret-token"}
	ts2 := httptest.NewServer(service2.Handler())
	defer ts2.Close()

	aliceRecovered, err := clientapi.New(ts2.URL, "").Enroll("shared-join-code", alice.RegisterRequest(), alice.PrivateKey)
	if err != nil {
		t.Fatalf("legitimate kicked Alice PoP recovery failed: %v", err)
	}
	if aliceRecovered.Member.VirtualIP != aliceInitial.Member.VirtualIP || aliceRecovered.Member.Name != "Alice" {
		t.Fatalf("recovered Alice = %+v, want IP=%s Name=Alice", aliceRecovered.Member, aliceInitial.Member.VirtualIP)
	}
	if aliceRecovered.Token == aliceInitial.Token {
		t.Fatal("recovered Alice received old revoked token")
	}
	if _, err := clientapi.New(ts2.URL, aliceRecovered.Token).Session(); err != nil {
		t.Fatalf("recovered Alice session failed: %v", err)
	}

	// 5) Admin token can still re-enroll without member token or PoP.
	adminEnrollBody, _ := json.Marshal(map[string]any{"code": "admin-secret-token", "device": alice.RegisterRequest()})
	adminResp, err := http.Post(ts2.URL+"/api/v1/enroll", "application/json", bytes.NewReader(adminEnrollBody))
	if err != nil {
		t.Fatal(err)
	}
	adminResp.Body.Close()
	if adminResp.StatusCode != http.StatusCreated {
		t.Fatalf("admin re-enroll status = %d, want 201", adminResp.StatusCode)
	}
}

func TestClientEnrollBackwardCompatibleWithServerWithoutChallengeEndpoint(t *testing.T) {
	id, err := clientidentity.LoadOrCreate(filepath.Join(t.TempDir(), "legacy.json"))
	if err != nil {
		t.Fatal(err)
	}
	legacyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/enroll" {
			writeError(w, http.StatusConflict, "device is already enrolled")
			return
		}
		writeError(w, http.StatusNotFound, "not found")
	}))
	defer legacyServer.Close()

	_, err = clientapi.New(legacyServer.URL, "").Enroll("join-code", id.RegisterRequest(), id.PrivateKey)
	var httpErr *clientapi.HTTPError
	if err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("legacy 409 fallback err = %v", err)
	}
	if ok := func() bool {
		_, ok := err.(*clientapi.HTTPError)
		return ok
	}(); !ok {
		t.Fatalf("expected *clientapi.HTTPError, got %T (%v)", err, httpErr)
	}
}

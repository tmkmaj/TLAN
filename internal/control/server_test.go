package control

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/network"
	"github.com/private-radminlan/lanmesh/internal/storage"
)

func TestDeviceControlPlaneLifecycle(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	service := &Server{Store: store, AdminToken: "token"}
	h := httptest.NewServer(service.Handler())
	defer h.Close()
	key := "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	register := core.RegisterDeviceRequest{DeviceID: core.DeviceID("dev-test"), WireGuardPublicKey: key, DisplayName: "Desktop"}
	body, _ := json.Marshal(register)
	req, _ := http.NewRequest(http.MethodPost, h.URL+"/api/v1/devices/register", bytes.NewReader(body))
	req.Header.Set("X-Admin-Token", "token")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	network, err := store.CreateNetwork("Private", "network-password", "10.240.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.JoinRegisteredNetwork(core.NetworkID(network.ID), "Desktop", "network-password", core.DeviceID("dev-test")); err != nil {
		t.Fatal(err)
	}
	candidateBody := `{"candidates":[{"kind":"host","transport":"udp","address":"10.0.0.2:4000","priority":10}]}`
	req, _ = http.NewRequest(http.MethodPost, h.URL+"/api/v1/networks/"+network.ID+"/devices/dev-test/candidates", bytes.NewReader([]byte(candidateBody)))
	req.Header.Set("X-Admin-Token", "token")
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("candidate status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	badReq, _ := http.NewRequest(http.MethodPost, h.URL+"/api/v1/devices/register", bytes.NewReader([]byte(`{"device_id":"bad id"}`)))
	badReq.Header.Set("X-Admin-Token", "token")
	badReq.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid register status = %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestRelayTicketRequiresRegisteredDevices(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	broker := network.NewRelayBroker(1024)
	service := &Server{Store: store, AdminToken: "token", Relay: broker}
	h := httptest.NewServer(service.Handler())
	defer h.Close()
	request := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, h.URL+"/api/v1/relay/sessions", bytes.NewBufferString(body))
		req.Header.Set("X-Admin-Token", "token")
		req.Header.Set("Content-Type", "application/json")
		resp, requestErr := http.DefaultClient.Do(req)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		return resp
	}
	netSummary, err := store.CreateNetwork("Relay", "network-password", "10.241.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	resp := request(`{"network_id":"` + netSummary.ID + `","source_device_id":"dev-a","target_device_id":"dev-b"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unregistered relay status = %d", resp.StatusCode)
	}
	resp.Body.Close()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for index, id := range []string{"dev-a", "dev-b"} {
		keyBytes := make([]byte, 32)
		copy(keyBytes, []byte(key))
		keyBytes[0] = byte(index)
		deviceKey := base64.StdEncoding.EncodeToString(keyBytes)
		_, _, err := store.RegisterDevice(core.RegisterDeviceRequest{DeviceID: core.DeviceID(id), WireGuardPublicKey: deviceKey})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"dev-a", "dev-b"} {
		if _, err := store.JoinRegisteredNetwork(core.NetworkID(netSummary.ID), id, "network-password", core.DeviceID(id)); err != nil {
			t.Fatal(err)
		}
	}
	resp = request(`{"network_id":"` + netSummary.ID + `","source_device_id":"dev-a","target_device_id":"dev-b","ttl_seconds":30}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("registered relay status = %d", resp.StatusCode)
	}
	var ticket network.RelayTicket
	if err := json.NewDecoder(resp.Body).Decode(&ticket); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !ticket.Valid(time.Now()) {
		t.Fatal("relay ticket is not valid")
	}
}

func TestDeleteDeviceDisconnectsRelaySession(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	summary, err := store.EnsurePrivateNetwork("Delete", "test-join-code", "10.242.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	key := "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	_, _, token, err := store.EnrollPrivate(core.RegisterDeviceRequest{DeviceID: "dev-a", WireGuardPublicKey: key}, "test-join-code")
	if err != nil {
		t.Fatal(err)
	}
	broker := network.NewRelayBroker(1024)
	defer broker.Close()
	ticket, err := broker.CreateSession(core.DeviceID("dev-a"), core.DeviceID("dev-b"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := broker.Attach(ticket.TicketFor(core.DeviceID("dev-a")), core.DeviceID("dev-a"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	service := &Server{Store: store, Relay: broker}
	h := httptest.NewServer(service.Handler())
	defer h.Close()
	req, _ := http.NewRequest(http.MethodDelete, h.URL+"/api/v1/networks/"+summary.ID+"/devices?id=dev-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 204", resp.StatusCode)
	}
	if snapshot := broker.Snapshot(); len(snapshot) != 0 {
		t.Fatalf("relay sessions after deletion = %+v, want none", snapshot)
	}
	if err := conn.Send([]byte("after-delete")); !errors.Is(err, network.ErrRelayClosed) {
		t.Fatalf("send after deletion error = %v, want ErrRelayClosed", err)
	}
}

func TestRelaySessionRenewalExtendsExpiryWithoutShortening(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	netSummary, err := store.EnsurePrivateNetwork("Renew", "test-join-code", "10.242.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	_, _, tokenA, err := store.EnrollPrivate(core.RegisterDeviceRequest{DeviceID: "dev-a", WireGuardPublicKey: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "test-join-code")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = store.EnrollPrivate(core.RegisterDeviceRequest{DeviceID: "dev-b", WireGuardPublicKey: "CgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "test-join-code")
	if err != nil {
		t.Fatal(err)
	}
	broker := network.NewRelayBroker(1024)
	defer broker.Close()
	h := httptest.NewServer((&Server{Store: store, Relay: broker}).Handler())
	defer h.Close()

	post := func(ttlSeconds int) network.RelayTicket {
		body := `{"network_id":"` + netSummary.ID + `","source_device_id":"dev-a","target_device_id":"dev-b","ttl_seconds":` + strconv.Itoa(ttlSeconds) + `}`
		req, _ := http.NewRequest(http.MethodPost, h.URL+"/api/v1/relay/sessions", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tokenA)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		var tkt network.RelayTicket
		if err := json.NewDecoder(resp.Body).Decode(&tkt); err != nil {
			t.Fatal(err)
		}
		return tkt
	}

	first := post(5)
	extended := post(300)
	if extended.SessionID != first.SessionID || !extended.ExpiresAt.After(first.ExpiresAt.Add(time.Minute)) {
		t.Fatalf("expected session renewal to extend expiry: first=%+v extended=%+v", first, extended)
	}
	pinned := post(1)
	if pinned.ExpiresAt.Before(extended.ExpiresAt) {
		t.Fatalf("short TTL shortened existing relay session: before=%v after=%v", extended.ExpiresAt, pinned.ExpiresAt)
	}
}

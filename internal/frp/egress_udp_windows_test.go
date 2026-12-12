//go:build windows

package frp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/private-radminlan/lanmesh/internal/netpolicy"
)

func TestUDPEgressProxyRelaysAndCloses(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, readErr := backend.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			_, _ = backend.WriteToUDP(buffer[:n], addr)
		}
	}()

	cfg := testConfig(t)
	cfg.Profile.Server.Host = "127.0.0.1"
	cfg.Profile.Server.Port = backend.LocalAddr().(*net.UDPAddr).Port
	proxy, err := startUDPEgressProxy(context.Background(), nil, cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	addr := proxy.Address()
	if !addr.IsValid() {
		t.Fatal("UDP egress proxy address is invalid")
	}
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(addr.Port())})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	payload := []byte("tlan-udp-egress")
	if _, err = client.Write(payload); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 2048)
	n, err := client.Read(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if string(buffer[:n]) != string(payload) {
		t.Fatalf("UDP relay response = %q, want %q", buffer[:n], payload)
	}
	if err = proxy.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUDPEgressProxyRejectsTLANRoute(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	cfg := testConfig(t)
	cfg.Profile.Server.Host = "127.0.0.1"
	cfg.Profile.Server.Port = backend.LocalAddr().(*net.UDPAddr).Port
	observer := &scriptedRouteObserver{routes: func(int) ([]netpolicy.Route, error) {
		return []netpolicy.Route{{
			Destination:       netip.MustParseAddr("127.0.0.1"),
			InterfaceName:     "TLAN",
			InterfacePrefixes: []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")},
		}}, nil
	}}
	proxy, err := startUDPEgressProxy(context.Background(), observer, cfg, []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")}, "TLAN")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if _, err = proxy.dialUpstream(context.Background()); !errors.Is(err, netpolicy.ErrForbiddenRoute) {
		t.Fatalf("UDP TLAN route error = %v", err)
	}
}

func TestUDPEgressProxyEnforcesSessionCapAndPIDFilter(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, readErr := backend.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			_, _ = backend.WriteToUDP(buffer[:n], addr)
		}
	}()

	cfg := testConfig(t)
	cfg.Profile.Server.Host = "127.0.0.1"
	cfg.Profile.Server.Port = backend.LocalAddr().(*net.UDPAddr).Port
	proxy, err := startUDPEgressProxy(context.Background(), nil, cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	// Matching PID allows relay; mismatched PID blocks new sessions before dialUpstream.
	proxy.SetAllowedPID(uint32(os.Getpid()))
	proxyAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(proxy.Address().Port())}
	c1, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c1.Write([]byte("pid-ok")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	if n, readErr := c1.Read(buf); readErr != nil || string(buf[:n]) != "pid-ok" {
		t.Fatalf("allowed PID relay failed: n=%d err=%v", n, readErr)
	}

	proxy.SetAllowedPID(^uint32(0) - 1)
	if _, err = proxy.sessionFor(c1.LocalAddr().(*net.UDPAddr)); err == nil {
		t.Fatal("expected mismatched PID to be rejected by sessionFor")
	}

	// Clear PID filter and verify maxUDPRelaySessions bound rejects the 33rd unique client.
	proxy.SetAllowedPID(0)
	clients := make([]*net.UDPConn, 0, maxUDPRelaySessions)
	for len(clients) < maxUDPRelaySessions-1 {
		c, dialErr := net.DialUDP("udp4", nil, proxyAddr)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		clients = append(clients, c)
		t.Cleanup(func() { _ = c.Close() })
		if _, sessErr := proxy.sessionFor(c.LocalAddr().(*net.UDPAddr)); sessErr != nil {
			t.Fatalf("session %d failed unexpectedly: %v", len(clients), sessErr)
		}
	}
	overflow, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer overflow.Close()
	if _, err = proxy.sessionFor(overflow.LocalAddr().(*net.UDPAddr)); err == nil {
		t.Fatalf("expected overflow session past %d to fail", maxUDPRelaySessions)
	}
}

func TestUDPEgressProxyPendingPIDBlocksStartupWindowAndRelaysAfterStart(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, readErr := backend.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			_, _ = backend.WriteToUDP(buf[:n], addr)
		}
	}()

	cfg := testConfig(t)
	cfg.Profile.Server.Host = "127.0.0.1"
	cfg.Profile.Server.Port = backend.LocalAddr().(*net.UDPAddr).Port

	// Verify Close() works cleanly even if StartWithAllowedPID is never called (e.g., verifyOnly).
	unused, err := newUDPEgressProxyPendingPID(context.Background(), nil, cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if !unused.Address().IsValid() {
		t.Fatal("pending proxy address is invalid")
	}
	if err := unused.Close(); err != nil {
		t.Fatalf("unused pending proxy Close: %v", err)
	}

	proxy, err := newUDPEgressProxyPendingPID(context.Background(), nil, cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	proxyAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(proxy.Address().Port())}
	attacker, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	// Before StartWithAllowedPID, sessionFor must fail closed and allocate 0 slots.
	if _, err := proxy.sessionFor(attacker.LocalAddr().(*net.UDPAddr)); err == nil {
		t.Fatal("expected pending-PID proxy to reject session before StartWithAllowedPID")
	}
	proxy.mu.Lock()
	sessCount := len(proxy.sessions)
	proxy.mu.Unlock()
	if sessCount != 0 {
		t.Fatalf("sessions before StartWithAllowedPID = %d, want 0", sessCount)
	}

	// Start serving with our PID set BEFORE serve() runs.
	proxy.StartWithAllowedPID(uint32(os.Getpid()))
	client, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("hello-started")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, err := client.Read(buf)
	if err != nil || string(buf[:n]) != "hello-started" {
		t.Fatalf("relay after StartWithAllowedPID: n=%d got=%q err=%v", n, string(buf[:n]), err)
	}
}

func TestUDPEgressProxyHotPathSkipsTableLookupAndCachesUnauthorizedFlood(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	cfg := testConfig(t)
	cfg.Profile.Server.Host = "127.0.0.1"
	cfg.Profile.Server.Port = backend.LocalAddr().(*net.UDPAddr).Port
	proxy, err := startUDPEgressProxy(context.Background(), nil, cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	var lookups atomic.Int32
	var lockHeldDuringLookup atomic.Bool
	proxy.ownerCache.fetchFn = func(pid uint32, scratch []byte) (map[uint16]struct{}, []byte, bool) {
		lookups.Add(1)
		if !proxy.mu.TryLock() {
			lockHeldDuringLookup.Store(true)
		} else {
			proxy.mu.Unlock()
		}
		return snapshotUDPLoopbackPortsForPID(pid, scratch)
	}

	proxy.SetAllowedPID(uint32(os.Getpid()))
	proxyAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(proxy.Address().Port())}
	client, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	clientAddr := client.LocalAddr().(*net.UDPAddr)

	// First packet creates the session (1 UDP table lookup outside p.mu).
	if _, err := proxy.sessionFor(clientAddr); err != nil {
		t.Fatalf("initial sessionFor: %v", err)
	}
	if lookups.Load() != 1 {
		t.Fatalf("initial lookups = %d, want 1", lookups.Load())
	}

	// Next 1000 packets on the existing session must perform ZERO table lookups.
	for i := 0; i < 1000; i++ {
		if _, err := proxy.sessionFor(clientAddr); err != nil {
			t.Fatalf("existing sessionFor #%d: %v", i, err)
		}
	}
	if lookups.Load() != 1 {
		t.Fatalf("existing session triggered %d UDP table lookups, want 1", lookups.Load())
	}

	// Unauthorized repeated packets from one port must hit negative cache without flooding GetExtendedUdpTable.
	lookups.Store(0)
	fakeAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	for i := 0; i < 500; i++ {
		if _, err := proxy.sessionFor(fakeAddr); err == nil {
			t.Fatal("expected unauthorized port to be rejected")
		}
	}
	if got := lookups.Load(); got > 1 {
		t.Fatalf("repeated unauthorized port caused %d lookups, want <= 1", got)
	}

	// Unauthorized flood rotating across 200 distinct ports must be capped by refresh burst.
	lookups.Store(0)
	for port := 2; port < 202; port++ {
		if _, err := proxy.sessionFor(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}); err == nil {
			t.Fatalf("expected unauthorized port %d to be rejected", port)
		}
	}
	if got := lookups.Load(); got > udpOwnerRefreshBurst {
		t.Fatalf("rotating unauthorized ports caused %d lookups, want <= %d", got, udpOwnerRefreshBurst)
	}
	if lockHeldDuringLookup.Load() {
		t.Fatal("p.mu was held while querying GetExtendedUdpTable")
	}
}

func TestUDPEgressProxyReservesSlotsForAllowedPID(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	cfg := testConfig(t)
	cfg.Profile.Server.Host = "127.0.0.1"
	cfg.Profile.Server.Port = backend.LocalAddr().(*net.UDPAddr).Port
	proxy, err := startUDPEgressProxy(context.Background(), nil, cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	proxyAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(proxy.Address().Port())}
	// Fill all 32 slots while unfiltered (simulating pre-PID foreign sessions).
	for i := 0; i < maxUDPRelaySessions; i++ {
		c, dialErr := net.DialUDP("udp4", nil, proxyAddr)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		t.Cleanup(func() { _ = c.Close() })
		if _, err := proxy.sessionFor(c.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("pre-PID slot %d: %v", i, err)
		}
	}

	// Once allowedPID is set, a legitimate socket owned by allowedPID must evict a foreign slot and succeed.
	proxy.SetAllowedPID(uint32(os.Getpid()))
	legit, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer legit.Close()
	if _, err := proxy.sessionFor(legit.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("allowed PID blocked by pre-PID foreign sessions: %v", err)
	}
}

func BenchmarkUDPEgressProxyExistingSessionWithPIDFilter(b *testing.B) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	defer backend.Close()
	cfg := Config{
		SchemaVersion: SchemaVersion,
		Profile: Profile{
			ID:     "bench",
			Server: Server{Host: "127.0.0.1", Port: backend.LocalAddr().(*net.UDPAddr).Port, Transport: "kcp"},
		},
	}
	proxy, err := startUDPEgressProxy(context.Background(), nil, cfg, nil, "")
	if err != nil {
		b.Fatal(err)
	}
	defer proxy.Close()

	proxy.SetAllowedPID(uint32(os.Getpid()))
	proxyAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(proxy.Address().Port())}
	client, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	clientAddr := client.LocalAddr().(*net.UDPAddr)
	if _, err := proxy.sessionFor(clientAddr); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := proxy.sessionFor(clientAddr); err != nil {
			b.Fatal(err)
		}
	}
}

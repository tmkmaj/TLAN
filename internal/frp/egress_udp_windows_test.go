//go:build windows

package frp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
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

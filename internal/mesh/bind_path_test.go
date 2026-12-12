package mesh

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestDirectPreferredUsesRelayOnlyForColdOrSlowDirectPath(t *testing.T) {
	now := time.Unix(100, 0)
	address := netip.MustParseAddrPort("198.51.100.10:40000")
	tests := []struct {
		name           string
		route          *peerRoute
		relayAvailable bool
		want           bool
	}{
		{name: "fresh low rtt", route: &peerRoute{direct: address, lastDirect: now, rtt: 20 * time.Millisecond}, relayAvailable: true, want: true},
		{name: "fresh high rtt", route: &peerRoute{direct: address, lastDirect: now, rtt: 500 * time.Millisecond, slow: true}, relayAvailable: true, want: false},
		{name: "fresh without relay", route: &peerRoute{direct: address, lastDirect: now, rtt: 500 * time.Millisecond, slow: true}, relayAvailable: false, want: true},
		{name: "warming up", route: &peerRoute{direct: address, lastDirect: now}, relayAvailable: true, want: true},
		{name: "stale", route: &peerRoute{direct: address, lastDirect: now.Add(-13 * time.Second), rtt: 20 * time.Millisecond}, relayAvailable: true, want: false},
		{name: "missing direct", route: &peerRoute{lastDirect: now}, relayAvailable: true, want: false},
		{name: "too many failures", route: &peerRoute{direct: address, lastDirect: now, rtt: 10 * time.Millisecond, failures: directFailureThreshold}, relayAvailable: true, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.route.directPreferred(now, test.relayAvailable); got != test.want {
				t.Fatalf("directPreferred() = %t, want %t", got, test.want)
			}
		})
	}
}

// The latency decision must have a deadband: a sample just above the "use
// direct" threshold but below the "drop direct" threshold keeps the existing
// choice, and only a sustained change flips it.
func TestDirectPreferredHysteresis(t *testing.T) {
	address := netip.MustParseAddrPort("198.51.100.10:40000")
	now := time.Unix(100, 0)
	route := peerRoute{direct: address, lastDirect: now, rtt: 200 * time.Millisecond}
	if !route.directPreferred(now, true) {
		t.Fatal("a latency between the two thresholds must not drop the direct path")
	}
	for i := 0; i < directRTTSamples-1; i++ {
		route.noteRTT(300 * time.Millisecond)
	}
	if route.slow {
		t.Fatal("entered slow mode before the debounce completed")
	}
	route.noteRTT(300 * time.Millisecond)
	if !route.slow {
		t.Fatal("did not enter slow mode after sustained high latency")
	}
	for i := 0; i < directRTTSamples-1; i++ {
		route.noteRTT(20 * time.Millisecond)
	}
	if !route.slow {
		t.Fatal("left slow mode before the debounce completed")
	}
	route.noteRTT(20 * time.Millisecond)
	if route.slow {
		t.Fatal("did not leave slow mode after sustained low latency")
	}
}

// A single lost probe must not move the flow, and a healthy socket must not
// steal the pinned mapping from the socket that owns it.
func TestPinnedSocketSurvivesHealthyPath(t *testing.T) {
	address := netip.MustParseAddrPort("198.51.100.10:40000")
	other := netip.MustParseAddrPort("198.51.100.10:40001")
	now := time.Unix(100, 0)
	route := peerRoute{}
	route.observeSuccess(now, address, 1, 20*time.Millisecond)
	for i := 0; i < directFailureThreshold-1; i++ {
		route.observeFailure(now)
	}
	if !route.directUsable(now) {
		t.Fatal("path was dropped before the failure threshold")
	}
	route.observeSuccess(now, other, 2, 20*time.Millisecond)
	if route.direct != address || route.directSocket != 1 {
		t.Fatalf("healthy pinned path migrated to %v socket %d", route.direct, route.directSocket)
	}
	route.observeFailure(now)
	route.observeSuccess(now, other, 2, 20*time.Millisecond)
	if route.direct != other || route.directSocket != 2 {
		t.Fatalf("path did not migrate after the failure threshold: %v socket %d", route.direct, route.directSocket)
	}
}

func TestAttributePeerPrefersAuthenticatedDirectAndDropsAmbiguousCandidates(t *testing.T) {
	sharedAddr := netip.MustParseAddrPort("203.0.113.10:40000")
	victim := netip.MustParseAddr("10.240.0.2")
	spoofed := netip.MustParseAddr("10.240.0.3")
	third := netip.MustParseAddr("10.240.0.4")

	b := &meshBind{
		routes: map[netip.Addr]*peerRoute{
			victim:  {direct: sharedAddr, directSocket: 0},
			spoofed: {candidates: []netip.AddrPort{sharedAddr}},
		},
	}
	if got := b.attributePeer(sharedAddr, 0); got != victim {
		t.Fatalf("attributePeer() = %v, want authenticated direct peer %v", got, victim)
	}
	if got := b.attributePeer(sharedAddr, 1); got != spoofed {
		t.Fatalf("attributePeer() on unmatched socket = %v, want candidate %v", got, spoofed)
	}

	b.routes[third] = &peerRoute{candidates: []netip.AddrPort{sharedAddr}}
	b.routes[victim].direct = netip.AddrPort{}
	if got := b.attributePeer(sharedAddr, 0); got.IsValid() {
		t.Fatalf("attributePeer() with duplicate candidates = %v, want invalid (drop)", got)
	}
}

func TestDirectBulkTrafficSuppressesBufferbloatDemotion(t *testing.T) {
	address := netip.MustParseAddrPort("198.51.100.10:40000")
	now := time.Unix(1000, 0)
	route := peerRoute{direct: address, directSocket: 0, lastDirect: now, rtt: 20 * time.Millisecond}

	// Simulate active direct file transfer (> 32 KiB of 1280-byte packets within 1s).
	for i := 0; i < 32; i++ {
		route.noteDirectTraffic(now.Add(time.Duration(i)*10*time.Millisecond), 1280, false)
	}
	probeAt := now.Add(1 * time.Second)
	if !route.isBulkActive(probeAt) {
		t.Fatal("expected bulk mode to be active during direct file transfer")
	}
	for i := 0; i < directRTTSamples+2; i++ {
		route.noteRTTAt(probeAt.Add(time.Duration(i)*500*time.Millisecond), 400*time.Millisecond)
	}
	if route.slow {
		t.Fatal("active bulk transfer bufferbloat must not demote direct path to slow/relay")
	}
	if !route.directPreferred(probeAt.Add(2*time.Second), true) {
		t.Fatal("direct path must remain preferred during active bulk transfer")
	}

	// Once bulk traffic stops and the hold window expires, idle high RTT still triggers hysteresis.
	idleAt := now.Add(10 * time.Second)
	route.lastDirect = idleAt
	for i := 0; i < directRTTSamples; i++ {
		route.noteRTTAt(idleAt, 400*time.Millisecond)
	}
	if !route.slow {
		t.Fatal("idle high RTT should still trigger slow mode after bulk hold expires")
	}
}

func TestDirectInboundDataKeepsDirectUsable(t *testing.T) {
	address := netip.MustParseAddrPort("198.51.100.10:40000")
	start := time.Unix(2000, 0)
	route := peerRoute{direct: address, directSocket: 0, lastDirect: start, rtt: 15 * time.Millisecond}

	// Inbound data arrives 10s later; probe timestamp is now > directStaleAfter old at start+15s,
	// yet direct path is still actively receiving data from the pinned peer.
	route.noteDirectTraffic(start.Add(10*time.Second), 1200, true)
	if !route.directUsable(start.Add(15 * time.Second)) {
		t.Fatal("directUsable() = false despite recent inbound direct data")
	}
	// After abandoning on failures, liveness resets cleanly.
	for i := 0; i < directFailureThreshold; i++ {
		route.observeFailure(start.Add(16 * time.Second))
	}
	if route.directUsable(start.Add(16 * time.Second)) {
		t.Fatal("directUsable() = true after reaching failure threshold")
	}
}

func TestActiveDirectWriteErrorDoesNotSilentlySpillToRelay(t *testing.T) {
	// Create a closed UDP socket so WriteToUDPAddrPort fails deterministically.
	closedSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	_ = closedSock.Close()

	peer := netip.MustParseAddr("10.240.0.9")
	drops := 0
	b := &meshBind{
		udp:    closedSock,
		routes: map[netip.Addr]*peerRoute{},
		onDrop: func() { drops++ },
	}
	// Attach a non-nil zero-value StreamRelay: if Send silently fell through to
	// relay.Send(), it would panic or increment relayDrops. Instead it must drop
	// on the direct branch without touching the relay.
	b.routes[peer] = &peerRoute{
		direct:       netip.MustParseAddrPort("127.0.0.1:45000"),
		directSocket: 0,
		lastDirect:   time.Now(),
		rtt:          15 * time.Millisecond,
	}
	if err := b.Send([][]byte{make([]byte, 1280)}, &endpoint{address: netip.AddrPortFrom(peer, 1)}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if drops != 1 {
		t.Fatalf("drops = %d, want 1", drops)
	}
	if got := b.relayDrops.Load(); got != 0 {
		t.Fatalf("relayDrops = %d, want 0 (must not silently spill direct traffic onto relay)", got)
	}
}

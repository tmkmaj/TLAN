//go:build windows

package frp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/private-radminlan/lanmesh/internal/netpolicy"
	"golang.org/x/sys/windows"
)

const (
	udpSessionIdleTimeout  = 45 * time.Second
	udpSessionReapInterval = 15 * time.Second
	maxUDPRelaySessions    = 32

	udpOwnerCacheTTL      = 500 * time.Millisecond
	udpOwnerNegCacheTTL   = 500 * time.Millisecond
	udpOwnerMaxNegEntries = 256
	udpOwnerRefreshBurst  = 4
	udpOwnerRefreshWindow = 250 * time.Millisecond
)

type udpOwnerCache struct {
	mu          sync.Mutex
	pid         uint32
	fetchedAt   time.Time
	ports       map[uint16]struct{}
	negPorts    map[uint16]time.Time
	windowStart time.Time
	windowCount int
	buf         []byte
	fetchFn     func(pid uint32, scratch []byte) (map[uint16]struct{}, []byte, bool)
}

func (c *udpOwnerCache) reset() {
	c.mu.Lock()
	c.pid = 0
	c.fetchedAt = time.Time{}
	c.ports = nil
	c.negPorts = nil
	c.windowStart = time.Time{}
	c.windowCount = 0
	c.mu.Unlock()
}

func (c *udpOwnerCache) portOwnedByPID(port uint16, pid uint32, now time.Time) bool {
	if port == 0 || pid == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pid != pid {
		c.pid = pid
		c.fetchedAt = time.Time{}
		c.ports = nil
		c.negPorts = nil
		c.windowStart = time.Time{}
		c.windowCount = 0
	}
	if !c.fetchedAt.IsZero() && now.Sub(c.fetchedAt) < udpOwnerCacheTTL {
		if _, ok := c.ports[port]; ok {
			return true
		}
		if negExp, seen := c.negPorts[port]; seen && now.Before(negExp) {
			return false
		}
		if c.windowStart.IsZero() || now.Sub(c.windowStart) >= udpOwnerRefreshWindow {
			c.windowStart = now
			c.windowCount = 0
		}
		if c.windowCount >= udpOwnerRefreshBurst {
			c.recordNegativeLocked(port, now)
			return false
		}
	}
	if c.windowStart.IsZero() || now.Sub(c.windowStart) >= udpOwnerRefreshWindow {
		c.windowStart = now
		c.windowCount = 0
	}
	c.windowCount++
	fetch := c.fetchFn
	if fetch == nil {
		fetch = snapshotUDPLoopbackPortsForPID
	}
	ports, nextBuf, ok := fetch(pid, c.buf)
	c.buf = nextBuf
	if !ok {
		return false
	}
	c.ports = ports
	c.fetchedAt = now
	c.negPorts = nil
	if _, owned := c.ports[port]; owned {
		return true
	}
	c.recordNegativeLocked(port, now)
	return false
}

func (c *udpOwnerCache) recordNegativeLocked(port uint16, now time.Time) {
	if c.negPorts == nil {
		c.negPorts = make(map[uint16]time.Time)
	}
	if len(c.negPorts) >= udpOwnerMaxNegEntries {
		for k, exp := range c.negPorts {
			if !now.Before(exp) {
				delete(c.negPorts, k)
			}
		}
	}
	if len(c.negPorts) < udpOwnerMaxNegEntries {
		c.negPorts[port] = now.Add(udpOwnerNegCacheTTL)
	}
}

// udpEgressProxy is a loopback-only UDP relay for FRP transports that cannot
// use FRP's TCP proxyURL option (KCP and QUIC). It resolves and pins every
// upstream socket to a non-TLAN route, while presenting a stable loopback
// endpoint to the fixed frpc process.
type udpEgressProxy struct {
	listener      *net.UDPConn
	observer      netpolicy.Observer
	endpoint      netpolicy.Endpoint
	protected     []netip.Prefix
	meshInterface string

	ctx        context.Context
	cancel     context.CancelFunc
	requirePID bool
	allowedPID atomic.Uint32
	ownerCache udpOwnerCache

	mu        sync.Mutex
	sessions  map[string]*udpRelaySession
	started   bool
	closing   bool
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// SetAllowedPID restricts UDP relay sessions to loopback sockets owned by
// pid (typically the managed frpc subprocess). Passing 0 clears the filter.
func (p *udpEgressProxy) SetAllowedPID(pid uint32) {
	if p == nil {
		return
	}
	p.allowedPID.Store(pid)
	p.ownerCache.reset()
}

// StartWithAllowedPID sets the allowed subprocess PID and begins serving
// datagrams. Calling it before the child process resumes eliminates the startup
// window where unauthorized local processes could occupy relay slots.
func (p *udpEgressProxy) StartWithAllowedPID(pid uint32) {
	if p == nil {
		return
	}
	p.SetAllowedPID(pid)
	p.startLoops()
}

func (p *udpEgressProxy) startLoops() {
	p.mu.Lock()
	if p.closing || p.started {
		p.mu.Unlock()
		return
	}
	p.started = true
	p.wg.Add(2)
	p.mu.Unlock()
	go p.serve()
	go p.reapIdle()
}

type udpRelaySession struct {
	proxy    *udpEgressProxy
	client   *net.UDPAddr
	upstream *net.UDPConn
	ownerPID uint32
	lastSeen atomic.Int64
	closed   atomic.Bool
}

func newUDPEgressProxy(parent context.Context, observer netpolicy.Observer, cfg Config, protected []netip.Prefix, meshInterface string, requirePID bool) (*udpEgressProxy, error) {
	if parent == nil {
		parent = context.Background()
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, codedError(CodeLocalListenBusy, "启动 FRPS UDP 出口代理失败: %v", err)
	}
	ctx, cancel := context.WithCancel(parent)
	proxy := &udpEgressProxy{
		listener: listener, observer: observer,
		endpoint:  netpolicy.Endpoint{Host: cfg.Profile.Server.Host, Port: cfg.Profile.Server.Port, Label: "FRPS UDP control endpoint"},
		protected: append([]netip.Prefix(nil), protected...), meshInterface: meshInterface,
		ctx: ctx, cancel: cancel, requirePID: requirePID, sessions: make(map[string]*udpRelaySession),
	}
	return proxy, nil
}

// newUDPEgressProxyPendingPID binds the loopback UDP listener so its address
// can be rendered into frpc.toml, while holding serve() closed until
// StartWithAllowedPID is invoked with the spawned frpc PID before ResumeThread.
func newUDPEgressProxyPendingPID(parent context.Context, observer netpolicy.Observer, cfg Config, protected []netip.Prefix, meshInterface string) (*udpEgressProxy, error) {
	return newUDPEgressProxy(parent, observer, cfg, protected, meshInterface, true)
}

func startUDPEgressProxy(parent context.Context, observer netpolicy.Observer, cfg Config, protected []netip.Prefix, meshInterface string) (*udpEgressProxy, error) {
	proxy, err := newUDPEgressProxy(parent, observer, cfg, protected, meshInterface, false)
	if err != nil {
		return nil, err
	}
	proxy.startLoops()
	return proxy, nil
}

func (p *udpEgressProxy) Address() netip.AddrPort {
	if p == nil || p.listener == nil {
		return netip.AddrPort{}
	}
	addr, ok := p.listener.LocalAddr().(*net.UDPAddr)
	if !ok || addr == nil {
		return netip.AddrPort{}
	}
	return addr.AddrPort()
}

func (p *udpEgressProxy) Close() error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closing = true
		p.mu.Unlock()
		p.cancel()
		_ = p.listener.Close()
		p.mu.Lock()
		sessions := make([]*udpRelaySession, 0, len(p.sessions))
		for _, session := range p.sessions {
			sessions = append(sessions, session)
		}
		p.mu.Unlock()
		for _, session := range sessions {
			session.close()
		}
		p.wg.Wait()
	})
	return nil
}

func (p *udpEgressProxy) serve() {
	defer p.wg.Done()
	buffer := make([]byte, 65535)
	for {
		n, clientAddr, err := p.listener.ReadFromUDP(buffer)
		if err != nil {
			if p.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		session, err := p.sessionFor(clientAddr)
		if err != nil {
			continue
		}
		if _, err = session.upstream.Write(buffer[:n]); err != nil {
			p.removeSession(session)
		}
	}
}

func (p *udpEgressProxy) sessionFor(clientAddr *net.UDPAddr) (*udpRelaySession, error) {
	if clientAddr == nil {
		return nil, errors.New("UDP client address is nil")
	}
	allowedPID := p.allowedPID.Load()
	if p.requirePID && allowedPID == 0 {
		return nil, errors.New("UDP egress proxy waiting for allowed process PID")
	}
	client := *clientAddr
	key := client.String()
	now := time.Now()

	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		return nil, errors.New("UDP egress proxy is closing")
	}
	if session := p.sessions[key]; session != nil && !session.closed.Load() {
		// Hot path: never invoke GetExtendedUdpTable per packet or under p.mu.
		if allowedPID != 0 && session.ownerPID != allowedPID {
			p.mu.Unlock()
			return nil, errors.New("UDP client port no longer owned by allowed process")
		}
		session.lastSeen.Store(now.UnixNano())
		p.mu.Unlock()
		return session, nil
	}
	// Reserve all maxUDPRelaySessions slots for allowedPID: when allowedPID is
	// set, foreign sessions from any earlier unfiltered window can be evicted.
	if len(p.sessions) >= maxUDPRelaySessions && (allowedPID == 0 || !p.hasForeignSessionLocked(allowedPID)) {
		p.mu.Unlock()
		return nil, errors.New("UDP egress proxy active session limit reached")
	}
	p.mu.Unlock()

	// Verify PID ownership ONLY on new session creation, completely outside p.mu,
	// backed by a short-TTL snapshot & negative cache.
	if allowedPID != 0 && !p.ownerCache.portOwnedByPID(uint16(client.Port), allowedPID, now) {
		return nil, errors.New("UDP client socket is not owned by allowed process")
	}

	upstream, err := p.dialUpstream(p.ctx)
	if err != nil {
		return nil, err
	}
	session := &udpRelaySession{proxy: p, client: &client, upstream: upstream, ownerPID: allowedPID}
	session.lastSeen.Store(time.Now().UnixNano())
	var evicted []*udpRelaySession
	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		session.close()
		return nil, errors.New("UDP egress proxy is closing")
	}
	if existing := p.sessions[key]; existing != nil && !existing.closed.Load() {
		if allowedPID == 0 || existing.ownerPID == allowedPID {
			p.mu.Unlock()
			session.close()
			return existing, nil
		}
		delete(p.sessions, key)
		evicted = append(evicted, existing)
	}
	if len(p.sessions) >= maxUDPRelaySessions && allowedPID != 0 {
		for k, s := range p.sessions {
			if s.ownerPID != allowedPID {
				delete(p.sessions, k)
				evicted = append(evicted, s)
				if len(p.sessions) < maxUDPRelaySessions {
					break
				}
			}
		}
	}
	if len(p.sessions) >= maxUDPRelaySessions {
		p.mu.Unlock()
		session.close()
		for _, s := range evicted {
			s.close()
		}
		return nil, errors.New("UDP egress proxy active session limit reached")
	}
	p.sessions[key] = session
	p.wg.Add(1)
	p.mu.Unlock()
	for _, s := range evicted {
		s.close()
	}
	go session.readLoop()
	return session, nil
}

func (p *udpEgressProxy) hasForeignSessionLocked(allowedPID uint32) bool {
	if allowedPID == 0 {
		return false
	}
	for _, s := range p.sessions {
		if s.ownerPID != allowedPID {
			return true
		}
	}
	return false
}

func (p *udpEgressProxy) dialUpstream(ctx context.Context) (*net.UDPConn, error) {
	planner := netpolicy.Planner{Observer: p.observer}
	routes, err := planner.ResolveControlRoutes(ctx, p.endpoint, p.protected, p.meshInterface)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, route := range routes {
		conn, err := dialUDPRoute(ctx, p.endpoint, route)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no UDP route was available")
	}
	return nil, lastErr
}

func dialUDPRoute(ctx context.Context, endpoint netpolicy.Endpoint, route netpolicy.Route) (*net.UDPConn, error) {
	address := endpoint.Host
	if route.Destination.IsValid() {
		address = route.Destination.String()
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if route.InterfaceIndex != 0 && !route.Destination.IsLoopback() {
		index := route.InterfaceIndex
		dialer.Control = func(_, _ string, raw syscall.RawConn) error {
			var socketErr error
			if err := raw.Control(func(fd uintptr) {
				socketErr = bindUDPSocketToInterface(windows.Handle(fd), index)
			}); err != nil {
				return err
			}
			return socketErr
		}
	}
	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(address, fmt.Sprint(endpoint.Port)))
	if err != nil {
		return nil, err
	}
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("UDP route returned a non-UDP connection")
	}
	return udp, nil
}

func bindUDPSocketToInterface(handle windows.Handle, interfaceIndex uint32) error {
	const ipUnicastIf = 31
	var networkOrder [4]byte
	binary.BigEndian.PutUint32(networkOrder[:], interfaceIndex)
	value := *(*uint32)(unsafe.Pointer(&networkOrder[0]))
	return windows.SetsockoptInt(handle, windows.IPPROTO_IP, ipUnicastIf, int(value))
}

func (s *udpRelaySession) readLoop() {
	defer s.proxy.wg.Done()
	buffer := make([]byte, 65535)
	for {
		n, err := s.upstream.Read(buffer)
		if err != nil {
			s.proxy.removeSession(s)
			return
		}
		if n == 0 {
			continue
		}
		if _, err = s.proxy.listener.WriteToUDP(buffer[:n], s.client); err != nil {
			s.proxy.removeSession(s)
			return
		}
		s.lastSeen.Store(time.Now().UnixNano())
	}
}

func (s *udpRelaySession) close() {
	if s == nil {
		return
	}
	if s.closed.CompareAndSwap(false, true) {
		_ = s.upstream.Close()
	}
}

func (p *udpEgressProxy) removeSession(session *udpRelaySession) {
	if session == nil {
		return
	}
	key := session.client.String()
	p.mu.Lock()
	if p.sessions[key] == session {
		delete(p.sessions, key)
	}
	p.mu.Unlock()
	session.close()
}

func (p *udpEgressProxy) reapIdle() {
	defer p.wg.Done()
	ticker := time.NewTicker(udpSessionReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-ticker.C:
			cutoff := now.Add(-udpSessionIdleTimeout).UnixNano()
			p.mu.Lock()
			stale := make([]*udpRelaySession, 0)
			for key, session := range p.sessions {
				if session.lastSeen.Load() < cutoff {
					delete(p.sessions, key)
					stale = append(stale, session)
				}
			}
			p.mu.Unlock()
			for _, session := range stale {
				session.close()
			}
		}
	}
}

var (
	modIphlpapi              = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedUdpTable  = modIphlpapi.NewProc("GetExtendedUdpTable")
)

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

func udpLoopbackPortOwnedByPID(port uint16, pid uint32) bool {
	if port == 0 || pid == 0 {
		return false
	}
	ports, _, ok := snapshotUDPLoopbackPortsForPID(pid, nil)
	if !ok {
		return false
	}
	_, owned := ports[port]
	return owned
}

func snapshotUDPLoopbackPortsForPID(pid uint32, scratch []byte) (map[uint16]struct{}, []byte, bool) {
	if pid == 0 {
		return nil, scratch, false
	}
	const (
		afInet          = 2
		udpTableOwnerID = 1
		loopbackNetOrd  = 0x0100007f // 127.0.0.1 in network byte order (little-endian uint32)
	)
	buf := scratch
	if len(buf) < 4096 {
		buf = make([]byte, 4096)
	}
	size := uint32(len(buf))
	for attempt := 0; attempt < 4; attempt++ {
		if int(size) > len(buf) {
			buf = make([]byte, size)
		}
		ret, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			afInet,
			udpTableOwnerID,
			0,
		)
		if ret == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			if size < 4096 {
				size = 4096
			}
			continue
		}
		if ret != 0 || len(buf) < 4 {
			return nil, buf, false
		}
		count := binary.LittleEndian.Uint32(buf[:4])
		rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
		maxCount := (len(buf) - 4) / int(rowSize)
		if int(count) > maxCount {
			count = uint32(maxCount)
		}
		ports := make(map[uint16]struct{})
		for i := 0; i < int(count); i++ {
			offset := 4 + i*int(rowSize)
			row := (*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[offset]))
			if row.OwningPID != pid {
				continue
			}
			if row.LocalAddr == 0 || row.LocalAddr == loopbackNetOrd {
				rowPort := uint16(row.LocalPort>>8) | uint16(row.LocalPort&0xff)<<8
				ports[rowPort] = struct{}{}
			}
		}
		return ports, buf, true
	}
	return nil, buf, false
}

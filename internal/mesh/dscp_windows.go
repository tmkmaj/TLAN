//go:build windows

package mesh

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

const (
	dscpExpeditedForwardingTOS = 0xb8 // DSCP EF (46) << 2
)

// configureGameSocket marks the WireGuard UDP socket for low-latency delivery
// (best-effort DSCP EF). We deliberately do NOT set IP_DONTFRAGMENT so links
// with slightly lower PMTU (PPPoE/CGNAT/VPN) never fail full-size data writes
// with WSAEMSGSIZE and disrupt direct P2P bulk transfers.
func configureGameSocket(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		if err := windows.SetsockoptInt(handle, windows.IPPROTO_IP, windows.IP_TOS, dscpExpeditedForwardingTOS); err != nil {
			socketErr = fmt.Errorf("set UDP DSCP EF: %w", err)
			return
		}
	}); err != nil {
		return err
	}
	return socketErr
}

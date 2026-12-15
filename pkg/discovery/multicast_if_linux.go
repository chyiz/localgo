//go:build linux

package discovery

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// setMulticastInterface pins outgoing IPv4 multicast packets on conn to localIP
// via IP_MULTICAST_IF. On multi-homed Linux hosts where the default multicast
// route points at a different interface, binding localAddr alone is not enough.
func setMulticastInterface(conn *net.UDPConn, localIP net.IP) error {
	ip4 := localIP.To4()
	if ip4 == nil {
		return nil
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var sockErr error
	var addr [4]byte
	copy(addr[:], ip4)
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInet4Addr(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_IF, addr)
	}); err != nil {
		return fmt.Errorf("control fd: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("setsockopt IP_MULTICAST_IF: %w", sockErr)
	}
	return nil
}

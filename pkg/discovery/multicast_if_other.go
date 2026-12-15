//go:build !linux

package discovery

import "net"

func setMulticastInterface(conn *net.UDPConn, localIP net.IP) error {
	return nil
}

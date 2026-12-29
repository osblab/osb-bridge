//go:build !linux

package main

import (
	"encoding/binary"
	"net"
)

// icmpEcho on Windows/macOS: ICMP forwarding is not implemented in the Phase 1 spike.
// UDP and TCP (including DNS) are forwarded; ping from the MCU gets no reply.
func icmpEcho(dst net.IP, req []byte) ([]byte, error) {
	_ = binary.BigEndian
	return nil, nil
}

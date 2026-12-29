//go:build linux

package main

import (
	"encoding/binary"
	"net"
	"os"
	"syscall"
	"time"
)

// icmpEcho forwards the MCU's echo request with an unprivileged Linux datagram ICMP socket
// (SOCK_DGRAM + IPPROTO_ICMP, allowed when net.ipv4.ping_group_range includes the user's group).
// The kernel rewrites the echo id, so the reply is rebuilt with the MCU's original id and sequence.
func icmpEcho(dst net.IP, req []byte) ([]byte, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], dst.To4())
	msg := make([]byte, len(req))
	copy(msg, req)
	msg[0] = 8
	binary.BigEndian.PutUint16(msg[4:6], uint16(os.Getpid()&0xffff))
	putICMPChecksum(msg)
	if err := syscall.Sendto(fd, msg, 0, &sa); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	buf := make([]byte, 1500)
	for time.Now().Before(deadline) {
		tv := syscall.NsecToTimeval(time.Until(deadline).Nanoseconds())
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		k, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		if k < 8 || buf[0] != 0 {
			continue
		}
		out := make([]byte, k)
		copy(out, buf[:k])
		copy(out[4:8], req[4:8])
		putICMPChecksum(out)
		return out, nil
	}
	return nil, nil
}

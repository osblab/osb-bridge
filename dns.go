package main

import (
	"bufio"
	"net"
	"os"
	"strings"
)

// upstreamDNS returns the PC's first IPv4 resolver, or 1.1.1.1.
func upstreamDNS() net.IP {
	f, err := os.Open("/etc/resolv.conf")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 && fields[0] == "nameserver" {
				if ip := net.ParseIP(fields[1]).To4(); ip != nil && !ip.IsLoopback() {
					return ip
				}
			}
		}
	}
	return net.IPv4(1, 1, 1, 1)
}

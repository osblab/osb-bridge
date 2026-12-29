//go:build !linux && !windows

package main

import (
	"errors"
	"net"
)

func openL2(name string) (l2Device, error) {
	return nil, errors.New("Ethernet L2 mode is not implemented on this OS in Phase 1; NAT mode still works")
}

func listAdapters() []adapter {
	ifs, _ := net.Interfaces()
	var out []adapter
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback == 0 {
			out = append(out, adapter{Name: ifi.Name, Desc: ifi.Name, Up: ifi.Flags&net.FlagUp != 0})
		}
	}
	return out
}

func npcapAvailable() (bool, string) { return false, "Npcap is Windows-only" }

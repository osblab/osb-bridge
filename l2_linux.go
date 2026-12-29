//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

const ethPAll = 0x0003

type linuxL2 struct {
	fd   int
	mac  net.HardwareAddr
	name string
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// openL2 opens an AF_PACKET raw socket on the named interface. Needs CAP_NET_RAW (sudo or setcap).
func openL2(name string) (l2Device, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("raw Ethernet access denied: run osb-bridge with sudo or give it CAP_NET_RAW (sudo setcap cap_net_raw+ep osb-bridge-linux)")
		}
		return nil, err
	}
	addr := &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifi.Index}
	if err := syscall.Bind(fd, addr); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &linuxL2{fd: fd, mac: ifi.HardwareAddr, name: name}, nil
}

func (l *linuxL2) ReadFrame() ([]byte, error) {
	buf := make([]byte, 2048)
	for {
		n, from, err := syscall.Recvfrom(l.fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, err
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue // frames this PC sent, including our own injections
		}
		return append([]byte(nil), buf[:n]...), nil
	}
}

func (l *linuxL2) WriteFrame(f []byte) error {
	_, err := syscall.Write(l.fd, f)
	return err
}

func (l *linuxL2) Close() error             { return syscall.Close(l.fd) }
func (l *linuxL2) HWAddr() net.HardwareAddr { return l.mac }

func listAdapters() []adapter {
	ifs, _ := net.Interfaces()
	var out []adapter
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback != 0 || len(ifi.HardwareAddr) != 6 {
			continue
		}
		_, werr := os.Stat("/sys/class/net/" + ifi.Name + "/wireless")
		_, perr := os.Stat("/sys/class/net/" + ifi.Name + "/phy80211")
		_, cerr := os.Stat("/sys/class/net/" + ifi.Name + "/carrier")
		carrier := ""
		if b, err := os.ReadFile("/sys/class/net/" + ifi.Name + "/carrier"); err == nil {
			carrier = string(b)
		}
		out = append(out, adapter{
			Name:     ifi.Name,
			Desc:     ifi.Name,
			WiFi:     werr == nil || perr == nil,
			Up:       ifi.Flags&net.FlagUp != 0 && (cerr != nil || carrier == "" || carrier[0] == '1'),
			Hardware: ifi.HardwareAddr.String(),
		})
	}
	return out
}

func npcapAvailable() (bool, string) { return true, "" }

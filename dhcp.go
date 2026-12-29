package main

// Minimal DHCP server for the Wi-Fi L3 NAT fallback: it always leases 10.77.0.2 to the bridged MCU,
// with gateway and DNS 10.77.0.1 (osb-bridge itself).

import (
	"encoding/binary"
	"net"
)

const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpDecline  = 4
	dhcpAck      = 5
	dhcpNak      = 6
	dhcpRelease  = 7
	dhcpInform   = 8
)

type dhcpMsg struct {
	op, hlen  byte
	xid       uint32
	flags     uint16
	ciaddr    net.IP
	chaddr    net.HardwareAddr
	msgType   byte
	requested net.IP
	serverID  net.IP
}

var dhcpMagic = []byte{0x63, 0x82, 0x53, 0x63}

func parseDHCP(b []byte) (*dhcpMsg, bool) {
	if len(b) < 240 || (b[0] != 1 && b[0] != 2) || string(b[236:240]) != string(dhcpMagic) {
		return nil, false
	}
	hlen := int(b[2])
	if hlen < 1 || hlen > 16 {
		hlen = 6
	}
	m := &dhcpMsg{
		op:     b[0],
		hlen:   b[2],
		xid:    binary.BigEndian.Uint32(b[4:8]),
		flags:  binary.BigEndian.Uint16(b[10:12]),
		ciaddr: net.IP(append([]byte(nil), b[12:16]...)),
		chaddr: net.HardwareAddr(append([]byte(nil), b[28:28+hlen]...)),
	}
	for i := 240; i < len(b); {
		o := b[i]
		if o == 255 {
			break
		}
		if o == 0 {
			i++
			continue
		}
		if i+1 >= len(b) {
			break
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			break
		}
		v := b[i+2 : i+2+l]
		switch {
		case o == 53 && l == 1:
			m.msgType = v[0]
		case o == 50 && l == 4:
			m.requested = net.IP(append([]byte(nil), v...))
		case o == 54 && l == 4:
			m.serverID = net.IP(append([]byte(nil), v...))
		}
		i += 2 + l
	}
	return m, m.msgType != 0
}

type dhcpConfig struct {
	serverIP net.IP // 10.77.0.1
	leaseIP  net.IP // 10.77.0.2
	mask     net.IP // 255.255.255.0
	dns      net.IP
	leaseSec uint32
}

func appendOpt(b []byte, code byte, v ...byte) []byte {
	b = append(b, code, byte(len(v)))
	return append(b, v...)
}

// dhcpReply builds the BOOTP/DHCP reply payload (no UDP/IP headers).
func dhcpReply(req *dhcpMsg, kind byte, cfg dhcpConfig) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 2, 1, 6
	binary.BigEndian.PutUint32(b[4:8], req.xid)
	binary.BigEndian.PutUint16(b[10:12], req.flags)
	if kind != dhcpNak {
		copy(b[16:20], cfg.leaseIP.To4())
	}
	copy(b[20:24], cfg.serverIP.To4())
	copy(b[28:34], req.chaddr)
	copy(b[236:240], dhcpMagic)
	b = appendOpt(b, 53, kind)
	b = appendOpt(b, 54, cfg.serverIP.To4()...)
	if kind != dhcpNak {
		var lease [4]byte
		binary.BigEndian.PutUint32(lease[:], cfg.leaseSec)
		b = appendOpt(b, 51, lease[:]...)
		b = appendOpt(b, 1, cfg.mask.To4()...)
		b = appendOpt(b, 3, cfg.serverIP.To4()...)
		b = appendOpt(b, 6, cfg.dns.To4()...)
		b = appendOpt(b, 28, 10, 77, 0, 255)
	}
	return append(b, 255)
}

// dhcpAnswer decides the reply type for a client message, or 0 for no reply.
func dhcpAnswer(req *dhcpMsg, cfg dhcpConfig) byte {
	switch req.msgType {
	case dhcpDiscover:
		return dhcpOffer
	case dhcpRequest:
		want := req.requested
		if want == nil && req.ciaddr != nil && !req.ciaddr.Equal(net.IPv4zero) {
			want = req.ciaddr
		}
		if req.serverID != nil && !req.serverID.Equal(cfg.serverIP) {
			return 0 // chosen another server
		}
		if want != nil && !want.Equal(cfg.leaseIP) {
			return dhcpNak
		}
		return dhcpAck
	}
	return 0
}

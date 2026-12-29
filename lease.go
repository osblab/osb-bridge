package main

import (
	"encoding/binary"
	"net"
)

// dhcpAckIP returns the address in a DHCP ACK addressed to this MCU, or "".
func dhcpAckIP(f []byte, mcu net.HardwareAddr) string {
	if len(f) < 14+20+8+240 || etherType(f) != etherTypeIPv4 {
		return ""
	}
	ip, ok := parseIPv4(f[14:])
	if !ok || ip.proto != protoUDP {
		return ""
	}
	u, ok := parseUDP(ip.payload)
	if !ok || u.sport != 67 || u.dport != 68 {
		return ""
	}
	b := u.payload
	if len(b) < 240 || b[0] != 2 || !macEqual(net.HardwareAddr(b[28:34]), mcu) || string(b[236:240]) != string(dhcpMagic) {
		return ""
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
		if o == 53 && l == 1 && i+2 < len(b) && b[i+2] == dhcpAck {
			return net.IP(b[16:20]).String()
		}
		i += 2 + l
	}
	_ = binary.BigEndian
	return ""
}

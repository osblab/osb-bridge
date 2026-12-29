package main

// Ethernet / ARP / IPv4 / UDP / TCP / DHCP helpers. Pure Go, standard library only.

import (
	"encoding/binary"
	"errors"
	"net"
)

const (
	ethHdrLen = 14
	maxFrame  = 1518
	minFrame  = 14

	etherTypeIPv4 = 0x0800
	etherTypeARP  = 0x0806

	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17
)

var broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// Wire protocol on /ws/lan-bridge: [ver=1][type][slot:2 big endian][payload].
const (
	protoVersion = 1
	msgFrame     = 1
	msgCtrl      = 2
	msgKeepalive = 3
)

func packMsg(kind byte, slot uint16, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[0] = protoVersion
	out[1] = kind
	binary.BigEndian.PutUint16(out[2:4], slot)
	copy(out[4:], payload)
	return out
}

func unpackMsg(b []byte) (kind byte, slot uint16, payload []byte, err error) {
	if len(b) < 4 || b[0] != protoVersion {
		return 0, 0, nil, errors.New("bad bridge message")
	}
	return b[1], binary.BigEndian.Uint16(b[2:4]), b[4:], nil
}

// frameSizeOK: 14..1518 bytes inclusive. VLAN-tagged frames (up to 1522) are not accepted.
func frameSizeOK(f []byte) bool {
	return len(f) >= minFrame && len(f) <= maxFrame
}

func macEqual(a, b net.HardwareAddr) bool {
	if len(a) != 6 || len(b) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// allowedEtherType: only IPv4 and ARP cross the bridge. IPv6 (0x86DD, rogue RA/NDP), 802.1Q VLAN
// (0x8100), LLDP (0x88CC) and everything else are dropped.
func allowedEtherType(et uint16) bool {
	return et == etherTypeIPv4 || et == etherTypeARP
}

// isIPv4MulticastMAC matches 01:00:5e:xx:xx:xx only (not IPv6 33:33 multicast or other group addresses).
func isIPv4MulticastMAC(m net.HardwareAddr) bool {
	return len(m) == 6 && m[0] == 0x01 && m[1] == 0x00 && m[2] == 0x5e
}

// arpFromMCUOK checks an ARP frame sent by the guest: Ethernet/IPv4 ARP header fields and a sender
// hardware address equal to the assigned MCU MAC, so the guest cannot poison ARP caches with another MAC.
func arpFromMCUOK(f []byte, mcu net.HardwareAddr) bool {
	if len(f) < ethHdrLen+28 {
		return false
	}
	p := f[ethHdrLen:]
	if binary.BigEndian.Uint16(p[0:2]) != 1 || binary.BigEndian.Uint16(p[2:4]) != etherTypeIPv4 || p[4] != 6 || p[5] != 4 {
		return false
	}
	return macEqual(net.HardwareAddr(p[8:14]), mcu)
}

// guestFrameReason validates a frame relayed from the server (the simulated MCU) before it is injected
// onto the physical NIC (Ethernet) or handed to the Wi-Fi NAT. It returns "" when the frame is allowed,
// otherwise a short drop reason (never frame contents).
func guestFrameReason(f []byte, mcu net.HardwareAddr) string {
	if !frameSizeOK(f) {
		return "size"
	}
	if !macEqual(net.HardwareAddr(f[6:12]), mcu) {
		return "src_mac"
	}
	et := etherType(f)
	if !allowedEtherType(et) {
		return "ethertype"
	}
	if et == etherTypeARP && !arpFromMCUOK(f, mcu) {
		if len(f) >= ethHdrLen+28 && macEqual(net.HardwareAddr(f[22:28]), mcu) {
			return "arp_format"
		}
		return "arp_sha"
	}
	return ""
}

// lanFrameReason validates a frame captured from the LAN before it is sent to the server.
func lanFrameReason(f []byte, mcu net.HardwareAddr) string {
	if !frameSizeOK(f) {
		return "size"
	}
	dst := net.HardwareAddr(f[0:6])
	if !(macEqual(dst, mcu) || macEqual(dst, broadcastMAC) || isIPv4MulticastMAC(dst)) {
		return "dst_mac"
	}
	if !allowedEtherType(etherType(f)) {
		return "ethertype"
	}
	return ""
}

// frameFromMCU accepts a frame the server relayed from the guest only if it passes every guest-side check.
func frameFromMCU(f []byte, mcu net.HardwareAddr) bool {
	return guestFrameReason(f, mcu) == ""
}

// frameForMCU accepts a LAN frame only if it passes every LAN-side check.
func frameForMCU(f []byte, mcu net.HardwareAddr) bool {
	return lanFrameReason(f, mcu) == ""
}

func etherType(f []byte) uint16 { return binary.BigEndian.Uint16(f[12:14]) }

func ethFrame(dst, src net.HardwareAddr, et uint16, payload []byte) []byte {
	f := make([]byte, ethHdrLen+len(payload))
	copy(f[0:6], dst)
	copy(f[6:12], src)
	binary.BigEndian.PutUint16(f[12:14], et)
	copy(f[ethHdrLen:], payload)
	if len(f) < 60 {
		f = append(f, make([]byte, 60-len(f))...)
	}
	return f
}

// ---- ARP ----

type arpPacket struct {
	op        uint16
	senderMAC net.HardwareAddr
	senderIP  net.IP
	targetMAC net.HardwareAddr
	targetIP  net.IP
}

func parseARP(p []byte) (*arpPacket, bool) {
	if len(p) < 28 || binary.BigEndian.Uint16(p[0:2]) != 1 || binary.BigEndian.Uint16(p[2:4]) != etherTypeIPv4 || p[4] != 6 || p[5] != 4 {
		return nil, false
	}
	return &arpPacket{
		op:        binary.BigEndian.Uint16(p[6:8]),
		senderMAC: net.HardwareAddr(append([]byte(nil), p[8:14]...)),
		senderIP:  net.IP(append([]byte(nil), p[14:18]...)),
		targetMAC: net.HardwareAddr(append([]byte(nil), p[18:24]...)),
		targetIP:  net.IP(append([]byte(nil), p[24:28]...)),
	}, true
}

func buildARP(op uint16, smac net.HardwareAddr, sip net.IP, tmac net.HardwareAddr, tip net.IP) []byte {
	p := make([]byte, 28)
	binary.BigEndian.PutUint16(p[0:2], 1)
	binary.BigEndian.PutUint16(p[2:4], etherTypeIPv4)
	p[4], p[5] = 6, 4
	binary.BigEndian.PutUint16(p[6:8], op)
	copy(p[8:14], smac)
	copy(p[14:18], sip.To4())
	copy(p[18:24], tmac)
	copy(p[24:28], tip.To4())
	return p
}

// ---- IPv4 ----

type ipv4Packet struct {
	raw      []byte
	hdrLen   int
	proto    byte
	src, dst net.IP
	payload  []byte
	fragOff  uint16
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func parseIPv4(p []byte) (*ipv4Packet, bool) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(p[0]&15) * 4
	total := int(binary.BigEndian.Uint16(p[2:4]))
	if ihl < 20 || total < ihl || total > len(p) {
		return nil, false
	}
	return &ipv4Packet{
		raw:     p[:total],
		hdrLen:  ihl,
		proto:   p[9],
		src:     net.IP(append([]byte(nil), p[12:16]...)),
		dst:     net.IP(append([]byte(nil), p[16:20]...)),
		payload: p[ihl:total],
		fragOff: binary.BigEndian.Uint16(p[6:8]) & 0x3fff,
	}, true
}

func buildIPv4(proto byte, src, dst net.IP, payload []byte, id uint16) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:6], id)
	p[8] = 64
	p[9] = proto
	copy(p[12:16], src.To4())
	copy(p[16:20], dst.To4())
	binary.BigEndian.PutUint16(p[10:12], ipChecksum(p[:20]))
	copy(p[20:], payload)
	return p
}

func transportChecksum(src, dst net.IP, proto byte, seg []byte) uint16 {
	pseudo := make([]byte, 12+len(seg))
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[9] = proto
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(seg)))
	copy(pseudo[12:], seg)
	return ipChecksum(pseudo)
}

// ---- UDP ----

type udpDatagram struct {
	sport, dport uint16
	payload      []byte
}

func parseUDP(p []byte) (*udpDatagram, bool) {
	if len(p) < 8 {
		return nil, false
	}
	l := int(binary.BigEndian.Uint16(p[4:6]))
	if l < 8 || l > len(p) {
		return nil, false
	}
	return &udpDatagram{binary.BigEndian.Uint16(p[0:2]), binary.BigEndian.Uint16(p[2:4]), p[8:l]}, true
}

func buildUDP(src, dst net.IP, sport, dport uint16, payload []byte) []byte {
	seg := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(seg[0:2], sport)
	binary.BigEndian.PutUint16(seg[2:4], dport)
	binary.BigEndian.PutUint16(seg[4:6], uint16(len(seg)))
	copy(seg[8:], payload)
	c := transportChecksum(src, dst, protoUDP, seg)
	if c == 0 {
		c = 0xffff // RFC 768: a computed zero is sent as all ones
	}
	binary.BigEndian.PutUint16(seg[6:8], c)
	return seg
}

// ---- TCP ----

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

type tcpSegment struct {
	sport, dport uint16
	seq, ack     uint32
	flags        byte
	window       uint16
	payload      []byte
	mss          uint16
	checksumOK   bool
}

func parseTCP(p []byte, src, dst net.IP) (*tcpSegment, bool) {
	if len(p) < 20 {
		return nil, false
	}
	off := int(p[12]>>4) * 4
	if off < 20 || off > len(p) {
		return nil, false
	}
	s := &tcpSegment{
		sport:      binary.BigEndian.Uint16(p[0:2]),
		dport:      binary.BigEndian.Uint16(p[2:4]),
		seq:        binary.BigEndian.Uint32(p[4:8]),
		ack:        binary.BigEndian.Uint32(p[8:12]),
		flags:      p[13],
		window:     binary.BigEndian.Uint16(p[14:16]),
		payload:    p[off:],
		checksumOK: transportChecksum(src, dst, protoTCP, p) == 0,
	}
	for i := 20; i < off; {
		k := p[i]
		if k == 0 {
			break
		}
		if k == 1 {
			i++
			continue
		}
		if i+1 >= off || p[i+1] < 2 || i+int(p[i+1]) > off {
			break
		}
		if k == 2 && p[i+1] == 4 {
			s.mss = binary.BigEndian.Uint16(p[i+2 : i+4])
		}
		i += int(p[i+1])
	}
	return s, true
}

func buildTCP(src, dst net.IP, sport, dport uint16, seq, ack uint32, flags byte, window uint16, payload []byte, mss uint16) []byte {
	hdr := 20
	if mss != 0 {
		hdr = 24
	}
	seg := make([]byte, hdr+len(payload))
	binary.BigEndian.PutUint16(seg[0:2], sport)
	binary.BigEndian.PutUint16(seg[2:4], dport)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12] = byte(hdr/4) << 4
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:16], window)
	if mss != 0 {
		seg[20], seg[21] = 2, 4
		binary.BigEndian.PutUint16(seg[22:24], mss)
	}
	copy(seg[hdr:], payload)
	binary.BigEndian.PutUint16(seg[16:18], transportChecksum(src, dst, protoTCP, seg))
	return seg
}

func seqLT(a, b uint32) bool  { return int32(a-b) < 0 }
func seqLEQ(a, b uint32) bool { return int32(a-b) <= 0 }

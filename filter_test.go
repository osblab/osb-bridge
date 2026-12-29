package main

// Defense-in-depth frame filter tests (client side).

import (
	"encoding/binary"
	"net"
	"testing"
)

var (
	lanPeer   = net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	ipv4Mcast = net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}
	ipv6Mcast = net.HardwareAddr{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
)

func arpBody(htype, ptype uint16, hlen, plen byte, sha net.HardwareAddr) []byte {
	p := make([]byte, 28)
	binary.BigEndian.PutUint16(p[0:2], htype)
	binary.BigEndian.PutUint16(p[2:4], ptype)
	p[4], p[5] = hlen, plen
	binary.BigEndian.PutUint16(p[6:8], 1)
	copy(p[8:14], sha)
	copy(p[14:18], []byte{192, 168, 1, 50})
	copy(p[24:28], []byte{192, 168, 1, 1})
	return p
}

func TestGuestFilterAllowsValidIPv4AndARP(t *testing.T) {
	if why := guestFrameReason(ethFrame(lanPeer, testMCU, etherTypeIPv4, make([]byte, 20)), testMCU); why != "" {
		t.Fatalf("valid IPv4 frame dropped: %s", why)
	}
	req := ethFrame(broadcastMAC, testMCU, etherTypeARP, arpBody(1, etherTypeIPv4, 6, 4, testMCU))
	if why := guestFrameReason(req, testMCU); why != "" {
		t.Fatalf("valid ARP request dropped: %s", why)
	}
	reply := ethFrame(lanPeer, testMCU, etherTypeARP, buildARP(2, testMCU, net.IPv4(192, 168, 1, 50), lanPeer, net.IPv4(192, 168, 1, 1)))
	if why := guestFrameReason(reply, testMCU); why != "" {
		t.Fatalf("valid ARP reply dropped: %s", why)
	}
	// Boundary sizes are accepted.
	exact := append(ethFrame(lanPeer, testMCU, etherTypeIPv4, nil), make([]byte, maxFrame-60)...)
	if len(exact) != maxFrame || guestFrameReason(exact, testMCU) != "" {
		t.Fatalf("1518-byte frame should be accepted (len=%d)", len(exact))
	}
	if guestFrameReason(ethFrame(lanPeer, testMCU, etherTypeIPv4, nil)[:minFrame], testMCU) != "" {
		t.Fatal("14-byte IPv4 header-only frame should pass the size check")
	}
}

func TestGuestFilterDropsSpoofedSourceMAC(t *testing.T) {
	other := net.HardwareAddr{0x02, 0x05, 0xb0, 1, 2, 3}
	if why := guestFrameReason(ethFrame(lanPeer, other, etherTypeIPv4, nil), testMCU); why != "src_mac" {
		t.Fatalf("spoofed source MAC not dropped: %q", why)
	}
	if why := guestFrameReason(ethFrame(lanPeer, lanPeer, etherTypeARP, arpBody(1, etherTypeIPv4, 6, 4, lanPeer)), testMCU); why != "src_mac" {
		t.Fatalf("spoofed ARP source not dropped: %q", why)
	}
}

func TestGuestFilterDropsARPWithSpoofedSHA(t *testing.T) {
	// Ethernet source is the MCU, but the ARP sender hardware address claims the router's MAC.
	f := ethFrame(broadcastMAC, testMCU, etherTypeARP, arpBody(1, etherTypeIPv4, 6, 4, lanPeer))
	if why := guestFrameReason(f, testMCU); why != "arp_sha" {
		t.Fatalf("ARP with spoofed SHA not dropped: %q", why)
	}
	short := ethFrame(broadcastMAC, testMCU, etherTypeARP, arpBody(1, etherTypeIPv4, 6, 4, testMCU))[:41]
	if guestFrameReason(short, testMCU) == "" {
		t.Fatal("ARP shorter than 42 bytes accepted")
	}
	for name, body := range map[string][]byte{
		"htype": arpBody(6, etherTypeIPv4, 6, 4, testMCU),
		"ptype": arpBody(1, 0x86dd, 6, 4, testMCU),
		"hlen":  arpBody(1, etherTypeIPv4, 8, 4, testMCU),
		"plen":  arpBody(1, etherTypeIPv4, 6, 16, testMCU),
	} {
		if why := guestFrameReason(ethFrame(broadcastMAC, testMCU, etherTypeARP, body), testMCU); why == "" {
			t.Fatalf("ARP with bad %s accepted", name)
		}
	}
}

func TestGuestFilterDropsDisallowedEtherTypes(t *testing.T) {
	for name, et := range map[string]uint16{"ipv6": 0x86DD, "vlan": 0x8100, "lldp": 0x88CC, "eapol": 0x888E, "802.3 len": 0x0026} {
		if why := guestFrameReason(ethFrame(broadcastMAC, testMCU, et, make([]byte, 40)), testMCU); why != "ethertype" {
			t.Fatalf("%s (0x%04x) not dropped: %q", name, et, why)
		}
	}
}

func TestGuestFilterDropsBadSizes(t *testing.T) {
	good := ethFrame(lanPeer, testMCU, etherTypeIPv4, nil)
	for _, n := range []int{0, 1, 13} {
		if why := guestFrameReason(good[:n], testMCU); why != "size" {
			t.Fatalf("%d-byte frame not dropped: %q", n, why)
		}
	}
	for _, n := range []int{1519, 1522, 9000} {
		big := append(append([]byte(nil), good...), make([]byte, n-len(good))...)
		if why := guestFrameReason(big, testMCU); why != "size" {
			t.Fatalf("%d-byte frame not dropped: %q", n, why)
		}
	}
	vlan := ethFrame(lanPeer, testMCU, 0x8100, make([]byte, 1522-14))
	if frameFromMCU(vlan, testMCU) || frameForMCU(vlan, testMCU) {
		t.Fatal("1522-byte VLAN frame accepted")
	}
}

func TestLANFilterDestinationAndEtherType(t *testing.T) {
	for name, dst := range map[string]net.HardwareAddr{"mcu": testMCU, "broadcast": broadcastMAC, "ipv4 multicast": ipv4Mcast} {
		if why := lanFrameReason(ethFrame(dst, lanPeer, etherTypeIPv4, nil), testMCU); why != "" {
			t.Fatalf("LAN frame to %s dropped: %s", name, why)
		}
		if why := lanFrameReason(ethFrame(dst, lanPeer, etherTypeARP, arpBody(2, etherTypeIPv4, 6, 4, lanPeer)), testMCU); why != "" {
			t.Fatalf("LAN ARP to %s dropped: %s", name, why)
		}
	}
	other := net.HardwareAddr{0x02, 0x05, 0xb0, 1, 2, 3}
	for name, dst := range map[string]net.HardwareAddr{"another unicast": other, "ipv6 multicast": ipv6Mcast, "other group": {0x01, 0x80, 0xc2, 0, 0, 0x0e}} {
		if why := lanFrameReason(ethFrame(dst, lanPeer, etherTypeIPv4, nil), testMCU); why != "dst_mac" {
			t.Fatalf("LAN frame to %s not dropped: %q", name, why)
		}
	}
	for name, et := range map[string]uint16{"ipv6": 0x86DD, "vlan": 0x8100, "lldp": 0x88CC} {
		if why := lanFrameReason(ethFrame(testMCU, lanPeer, et, make([]byte, 40)), testMCU); why != "ethertype" {
			t.Fatalf("LAN %s frame not dropped: %q", name, why)
		}
	}
	if why := lanFrameReason(ethFrame(testMCU, lanPeer, etherTypeIPv4, nil)[:10], testMCU); why != "size" {
		t.Fatalf("short LAN frame not dropped: %q", why)
	}
	if why := lanFrameReason(append(ethFrame(testMCU, lanPeer, etherTypeIPv4, nil), make([]byte, 1500)...), testMCU); why != "size" {
		t.Fatalf("oversized LAN frame not dropped: %q", why)
	}
}

func TestDropCountsAreTrackedPerRun(t *testing.T) {
	br := &bridgeRun{mcu: testMCU}
	br.noteDrop("to_lan", "ethertype")
	br.noteDrop("to_lan", "ethertype")
	br.noteDrop("from_lan", "dst_mac")
	got := br.dropCounts()
	if got["to_lan:ethertype"] != 2 || got["from_lan:dst_mac"] != 1 {
		t.Fatalf("unexpected drop counts: %v", got)
	}
	got["to_lan:ethertype"] = 99
	if br.dropCounts()["to_lan:ethertype"] != 2 {
		t.Fatal("dropCounts must return a copy")
	}
}

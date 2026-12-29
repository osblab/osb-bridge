package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testMCU = net.HardwareAddr{0x02, 0x05, 0xb0, 0xaa, 0xbb, 0xcc}

func TestWireCodec(t *testing.T) {
	f := ethFrame(broadcastMAC, testMCU, etherTypeARP, make([]byte, 28))
	k, slot, p, err := unpackMsg(packMsg(msgFrame, 2, f))
	if err != nil || k != msgFrame || slot != 2 || string(p) != string(f) {
		t.Fatalf("round trip failed: %v %d %d", err, k, slot)
	}
	if _, _, _, err := unpackMsg([]byte{2, 1, 0, 0}); err == nil {
		t.Fatal("bad version accepted")
	}
	if _, _, _, err := unpackMsg([]byte{1}); err == nil {
		t.Fatal("short message accepted")
	}
}

func TestFrameFilters(t *testing.T) {
	other := net.HardwareAddr{0x02, 0x05, 0xb0, 1, 2, 3}
	if !frameFromMCU(ethFrame(broadcastMAC, testMCU, etherTypeIPv4, nil), testMCU) {
		t.Fatal("own frame rejected")
	}
	if frameFromMCU(ethFrame(broadcastMAC, other, etherTypeIPv4, nil), testMCU) {
		t.Fatal("spoofed source accepted")
	}
	big := append(ethFrame(broadcastMAC, testMCU, etherTypeIPv4, nil), make([]byte, 1500)...)
	if frameFromMCU(big, testMCU) {
		t.Fatal("oversized frame accepted")
	}
	if !frameForMCU(ethFrame(testMCU, other, etherTypeIPv4, nil), testMCU) || !frameForMCU(ethFrame(broadcastMAC, other, etherTypeIPv4, nil), testMCU) {
		t.Fatal("frame for MCU rejected")
	}
	if frameForMCU(ethFrame(other, testMCU, etherTypeIPv4, nil), testMCU) {
		t.Fatal("frame for another MAC accepted")
	}
	if _, err := parseMAC("02:05:b0:aa:bb:cc"); err != nil {
		t.Fatal(err)
	}
	if _, err := parseMAC("52:54:00:12:34:56"); err == nil {
		t.Fatal("non-prefix MAC accepted")
	}
}

func TestOriginAllowlist(t *testing.T) {
	for _, o := range []string{"https://opensourcebox.com", "http://127.0.0.1:8000", "http://localhost:3000"} {
		if !originAllowed(o) {
			t.Errorf("%s should be allowed", o)
		}
	}
	for _, o := range []string{"", "https://evil.example", "http://opensourcebox.com", "https://opensourcebox.com.evil.example", "null", "http://192.168.1.5"} {
		if originAllowed(o) {
			t.Errorf("%s should be refused", o)
		}
	}
	if !wsURLAllowed("wss://opensourcebox.com/staging/ws/lan-bridge/0123456789abcdef?sid=x") || !wsURLAllowed("ws://127.0.0.1:8765/ws/lan-bridge/0123456789abcdef") {
		t.Fatal("valid ws url refused")
	}
	for _, u := range []string{"wss://evil.example/ws/lan-bridge/x", "ws://opensourcebox.com/ws/lan-bridge/x", "wss://opensourcebox.com/api/run/x"} {
		if wsURLAllowed(u) {
			t.Errorf("%s should be refused", u)
		}
	}
}

func doReq(h http.Handler, method, path, origin, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPairingAuth(t *testing.T) {
	a := newApp()
	h := a.handler()
	good := "https://opensourcebox.com"

	if rec := doReq(h, "GET", "/status", "https://evil.example", ""); rec.Code != 403 {
		t.Fatalf("evil origin status = %d", rec.Code)
	}
	if rec := doReq(h, "GET", "/status", "", ""); rec.Code != 403 {
		t.Fatalf("missing origin status = %d", rec.Code)
	}
	rec := doReq(h, "OPTIONS", "/attach", good, "")
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Private-Network") != "true" || rec.Header().Get("Access-Control-Allow-Origin") != good {
		t.Fatalf("preflight failed: %d %v", rec.Code, rec.Header())
	}
	var st map[string]any
	rec = doReq(h, "GET", "/status", good, "")
	json.Unmarshal(rec.Body.Bytes(), &st)
	if rec.Code != 200 || st["paired"] != false {
		t.Fatalf("status before pairing: %d %v", rec.Code, st)
	}
	if rec := doReq(h, "POST", "/attach", good, "{}"); rec.Code != 403 {
		t.Fatalf("attach before pairing = %d", rec.Code)
	}
	if rec := doReq(h, "POST", "/pair", good, `{"code":"000000x"}`); rec.Code != 403 {
		t.Fatalf("wrong code = %d", rec.Code)
	}
	code := a.code
	if rec := doReq(h, "POST", "/pair", good, `{"code":"`+code+`"}`); rec.Code != 200 {
		t.Fatalf("pair = %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(h, "GET", "/status", good, "")
	json.Unmarshal(rec.Body.Bytes(), &st)
	if st["paired"] != true {
		t.Fatal("not paired after correct code")
	}
	// The code is one-time: another origin cannot reuse it.
	if rec := doReq(h, "POST", "/pair", "http://127.0.0.1:8000", `{"code":"`+code+`"}`); rec.Code != 403 {
		t.Fatalf("reused code = %d", rec.Code)
	}
	// Paired origin still cannot attach to an arbitrary websocket host.
	if rec := doReq(h, "POST", "/attach", good, `{"wsUrl":"wss://evil.example/ws/lan-bridge/x","token":"t","mac":"02:05:b0:aa:bb:cc"}`); rec.Code != 400 {
		t.Fatalf("evil wsUrl = %d", rec.Code)
	}
	// Local dev origin is separate and still unpaired.
	rec = doReq(h, "GET", "/status", "http://127.0.0.1:8000", "")
	json.Unmarshal(rec.Body.Bytes(), &st)
	if st["paired"] != false {
		t.Fatal("pairing leaked to another origin")
	}
}

func dhcpClientFrame(kind byte, mac net.HardwareAddr, requested net.IP) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	binary.BigEndian.PutUint32(b[4:8], 0xabcdef01)
	binary.BigEndian.PutUint16(b[10:12], 0x8000)
	copy(b[28:34], mac)
	copy(b[236:240], dhcpMagic)
	b = appendOpt(b, 53, kind)
	if requested != nil {
		b = appendOpt(b, 50, requested.To4()...)
	}
	b = append(b, 255)
	seg := buildUDP(net.IPv4zero, net.IPv4bcast, 68, 67, b)
	ip := buildIPv4(protoUDP, net.IPv4zero, net.IPv4bcast, seg, 1)
	return ethFrame(broadcastMAC, mac, etherTypeIPv4, ip)
}

type collector struct {
	ch chan []byte
}

func (c *collector) send(f []byte) { c.ch <- append([]byte(nil), f...) }

func (c *collector) wait(t *testing.T, pred func([]byte) bool) []byte {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case f := <-c.ch:
			if pred(f) {
				return f
			}
		case <-deadline:
			t.Fatal("timed out waiting for frame")
		}
	}
}

func TestNATDHCPOfferAndAck(t *testing.T) {
	c := &collector{ch: make(chan []byte, 16)}
	n := newNAT(defaultNATConfig(testMCU), c.send)
	defer n.Close()

	n.Handle(dhcpClientFrame(dhcpDiscover, testMCU, nil))
	offer := c.wait(t, func(f []byte) bool { return len(f) >= 14 && etherType(f) == etherTypeIPv4 })
	t.Logf("offer len %d", len(offer))
	ip, okip := parseIPv4(offer[14:])
	if !okip {
		t.Fatalf("offer not ipv4 len=%d et=%x", len(offer), etherType(offer))
	}
	u, oku := parseUDP(ip.payload)
	if !oku {
		t.Fatalf("offer not udp proto=%d len=%d", ip.proto, len(ip.payload))
	}
	msg, ok := parseDHCP(u.payload)
	if !ok || msg.msgType != dhcpOffer || u.sport != 67 || u.dport != 68 {
		t.Fatalf("expected DHCP OFFER, got type %d", msg.msgType)
	}
	if got := net.IP(u.payload[16:20]).String(); got != "10.77.0.2" {
		t.Fatalf("offer yiaddr = %s", got)
	}
	if ipChecksum(ip.raw[:20]) != 0 {
		t.Fatal("bad IP checksum in offer")
	}
	opts := u.payload[240:]
	if !strings.Contains(string(opts), string([]byte{3, 4, 10, 77, 0, 1})) {
		t.Fatal("offer lacks router 10.77.0.1")
	}
	if n.LeaseIP() != "" {
		t.Fatal("lease recorded before ACK")
	}

	n.Handle(dhcpClientFrame(dhcpRequest, testMCU, net.IPv4(10, 77, 0, 2)))
	ack := c.wait(t, func(f []byte) bool { return etherType(f) == etherTypeIPv4 })
	ip, _ = parseIPv4(ack[14:])
	u, _ = parseUDP(ip.payload)
	msg, _ = parseDHCP(u.payload)
	if msg.msgType != dhcpAck {
		t.Fatalf("expected DHCP ACK, got %d", msg.msgType)
	}
	if n.LeaseIP() != "10.77.0.2" {
		t.Fatalf("lease = %q", n.LeaseIP())
	}
	if dhcpAckIP(ack, testMCU) != "10.77.0.2" {
		t.Fatal("dhcpAckIP did not read the lease")
	}

	// Asking for a different address is refused with NAK.
	n.Handle(dhcpClientFrame(dhcpRequest, testMCU, net.IPv4(10, 77, 0, 9)))
	nak := c.wait(t, func(f []byte) bool { return etherType(f) == etherTypeIPv4 })
	ip, _ = parseIPv4(nak[14:])
	u, _ = parseUDP(ip.payload)
	msg, _ = parseDHCP(u.payload)
	if msg.msgType != dhcpNak {
		t.Fatalf("expected NAK, got %d", msg.msgType)
	}
}

func TestNATARPResponder(t *testing.T) {
	c := &collector{ch: make(chan []byte, 16)}
	cfg := defaultNATConfig(testMCU)
	n := newNAT(cfg, c.send)
	defer n.Close()
	req := ethFrame(broadcastMAC, testMCU, etherTypeARP, buildARP(1, testMCU, net.IPv4(10, 77, 0, 2), make(net.HardwareAddr, 6), net.IPv4(10, 77, 0, 1)))
	n.Handle(req)
	reply := c.wait(t, func(f []byte) bool { return etherType(f) == etherTypeARP })
	a, ok := parseARP(reply[14:])
	if !ok || a.op != 2 || !a.senderIP.Equal(net.IPv4(10, 77, 0, 1)) || !macEqual(a.senderMAC, cfg.gwMAC) || !macEqual(a.targetMAC, testMCU) {
		t.Fatalf("bad ARP reply: %+v", a)
	}
	if !macEqual(net.HardwareAddr(reply[0:6]), testMCU) {
		t.Fatal("ARP reply not addressed to MCU")
	}
	// Spoofed source MAC is ignored.
	other := net.HardwareAddr{0x02, 0x05, 0xb0, 9, 9, 9}
	n.Handle(ethFrame(broadcastMAC, other, etherTypeARP, buildARP(1, other, net.IPv4(10, 77, 0, 2), make(net.HardwareAddr, 6), cfg.gwIP)))
	select {
	case <-c.ch:
		t.Fatal("answered ARP from a foreign MAC")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestNATUDPForwarding(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echo.WriteToUDP(append([]byte("echo:"), buf[:k]...), from)
		}
	}()
	c := &collector{ch: make(chan []byte, 16)}
	n := newNAT(defaultNATConfig(testMCU), c.send)
	defer n.Close()
	port := uint16(echo.LocalAddr().(*net.UDPAddr).Port)
	seg := buildUDP(net.IPv4(10, 77, 0, 2), net.IPv4(127, 0, 0, 1), 40000, port, []byte("hello"))
	n.Handle(ethFrame(n.cfg.gwMAC, testMCU, etherTypeIPv4, buildIPv4(protoUDP, net.IPv4(10, 77, 0, 2), net.IPv4(127, 0, 0, 1), seg, 2)))
	reply := c.wait(t, func(f []byte) bool {
		ip, ok := parseIPv4(f[14:])
		return ok && ip.proto == protoUDP
	})
	ip, _ := parseIPv4(reply[14:])
	u, _ := parseUDP(ip.payload)
	if string(u.payload) != "echo:hello" || u.dport != 40000 || u.sport != port || !ip.dst.Equal(net.IPv4(10, 77, 0, 2)) {
		t.Fatalf("bad UDP NAT reply %q %d->%d", u.payload, u.sport, u.dport)
	}
	if c := transportChecksum(ip.src, ip.dst, protoUDP, ip.payload); c != 0 {
		t.Fatalf("bad UDP checksum %x src=%v dst=%v udp=%x", c, ip.src, ip.dst, ip.payload)
	}
}

func TestNATTCPForwarding(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 1024)
				k, err := conn.Read(buf)
				if err != nil {
					return
				}
				conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\n" + strings.ToUpper(string(buf[:k]))))
			}()
		}
	}()
	c := &collector{ch: make(chan []byte, 64)}
	n := newNAT(defaultNATConfig(testMCU), c.send)
	defer n.Close()
	rport := uint16(ln.Addr().(*net.TCPAddr).Port)
	mcuIP, remote := net.IPv4(10, 77, 0, 2), net.IPv4(127, 0, 0, 1)
	sendTCP := func(seq, ack uint32, flags byte, payload []byte) {
		seg := buildTCP(mcuIP, remote, 41000, rport, seq, ack, flags, 65535, payload, 1460)
		n.Handle(ethFrame(n.cfg.gwMAC, testMCU, etherTypeIPv4, buildIPv4(protoTCP, mcuIP, remote, seg, 3)))
	}
	isTCP := func(f []byte) bool {
		ip, ok := parseIPv4(f[14:])
		return ok && ip.proto == protoTCP
	}
	const cseq = 1000
	sendTCP(cseq, 0, tcpSYN, nil)
	synack := c.wait(t, isTCP)
	ip, _ := parseIPv4(synack[14:])
	s, _ := parseTCP(ip.payload, ip.src, ip.dst)
	if s.flags&(tcpSYN|tcpACK) != tcpSYN|tcpACK || s.ack != cseq+1 || !s.checksumOK {
		t.Fatalf("bad SYN-ACK flags=%x ack=%d", s.flags, s.ack)
	}
	srvISN := s.seq
	sendTCP(cseq+1, srvISN+1, tcpACK, nil)
	sendTCP(cseq+1, srvISN+1, tcpPSH|tcpACK, []byte("ping"))
	data := c.wait(t, func(f []byte) bool {
		if !isTCP(f) {
			return false
		}
		ip, _ := parseIPv4(f[14:])
		s, _ := parseTCP(ip.payload, ip.src, ip.dst)
		return len(s.payload) > 0
	})
	ip, _ = parseIPv4(data[14:])
	s, _ = parseTCP(ip.payload, ip.src, ip.dst)
	if !strings.HasPrefix(string(s.payload), "HTTP/1.0 200 OK") || !strings.HasSuffix(string(s.payload), "PING") || !s.checksumOK {
		t.Fatalf("bad TCP NAT response %q", s.payload)
	}
	if s.seq != srvISN+1 || s.ack != cseq+1+4 {
		t.Fatalf("seq/ack mismatch seq=%d ack=%d", s.seq, s.ack)
	}

	// Connecting to a closed port yields RST.
	closed, _ := net.Listen("tcp4", "127.0.0.1:0")
	cport := uint16(closed.Addr().(*net.TCPAddr).Port)
	closed.Close()
	seg := buildTCP(mcuIP, remote, 41001, cport, 5, 0, tcpSYN, 65535, nil, 0)
	n.Handle(ethFrame(n.cfg.gwMAC, testMCU, etherTypeIPv4, buildIPv4(protoTCP, mcuIP, remote, seg, 4)))
	rst := c.wait(t, func(f []byte) bool {
		if !isTCP(f) {
			return false
		}
		ip, _ := parseIPv4(f[14:])
		s, _ := parseTCP(ip.payload, ip.src, ip.dst)
		return s.dport == 41001 && s.flags&tcpRST != 0
	})
	_ = rst
}

func TestWSClientHandshakeAndBinary(t *testing.T) {
	// A tiny server that speaks just enough RFC 6455 to test the client.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		k, _ := conn.Read(buf)
		req := string(buf[:k])
		key := ""
		for _, line := range strings.Split(req, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
				key = strings.TrimSpace(line[len("sec-websocket-key:"):])
			}
		}
		conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"))
		// read one masked client frame and echo it unmasked
		h := make([]byte, 2)
		io.ReadFull(conn, h)
		n := int(h[1] & 0x7f)
		var mask [4]byte
		io.ReadFull(conn, mask[:])
		p := make([]byte, n)
		io.ReadFull(conn, p)
		for i := range p {
			p[i] ^= mask[i%4]
		}
		conn.Write(append([]byte{0x82, byte(n)}, p...))
		time.Sleep(200 * time.Millisecond)
	}()
	ws, err := wsDial("ws://"+ln.Addr().String()+"/ws/lan-bridge/abc", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	payload := packMsg(msgFrame, 0, ethFrame(broadcastMAC, testMCU, etherTypeIPv4, nil))
	if err := ws.WriteBinary(payload); err != nil {
		t.Fatal(err)
	}
	op, got, err := ws.ReadMessage()
	if err != nil || op != 2 || string(got) != string(payload) {
		t.Fatalf("echo failed: %v op=%d", err, op)
	}
}

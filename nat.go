package main

// Wi-Fi L3 NAT fallback: a user-space gateway for one MCU.
// The MCU gets 10.77.0.2 from our DHCP, sends everything to 10.77.0.1 (our gateway MAC), and we
// forward UDP and TCP through ordinary OS sockets (net.Dial / net.ListenUDP), plus ICMP echo via
// an unprivileged ping socket where the OS allows it. No driver, no admin rights, no L2 bridging.
// Inbound TCP port forwarding listens on 127.0.0.1:<localPort> and synthesizes host->guest TCP
// connections from 10.77.0.1:<ephemeral> to 10.77.0.2:<guestPort>.

import (
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sort"
	"sync"
	"time"
)

type natConfig struct {
	gwMAC   net.HardwareAddr
	gwIP    net.IP
	mcuIP   net.IP
	mcuMAC  net.HardwareAddr
	dns     net.IP
	dial    func(network, addr string, timeout time.Duration) (net.Conn, error)
	listenU func(network string, laddr *net.UDPAddr) (*net.UDPConn, error)
}

func defaultNATConfig(mcu net.HardwareAddr) natConfig {
	return natConfig{
		gwMAC:   net.HardwareAddr{0x02, 0x05, 0xb0, 0xff, 0xff, 0x01},
		gwIP:    net.IPv4(10, 77, 0, 1),
		mcuIP:   net.IPv4(10, 77, 0, 2),
		mcuMAC:  mcu,
		dns:     net.IPv4(10, 77, 0, 1),
		dial:    net.DialTimeout,
		listenU: net.ListenUDP,
	}
}

type portForward struct {
	GuestPort int    `json:"guest_port"`
	LocalPort int    `json:"local_port"`
	URL       string `json:"url"`
}

type forwardEntry struct {
	guestPort int
	localPort int
	ln        net.Listener
}

type udpFlow struct {
	conn *net.UDPConn
	last time.Time
	// replyAsGW is set when the MCU sent DNS to the NAT gateway (10.77.0.1).
	// The answer must come back from that gateway, not from the upstream resolver.
	replyAsGW bool
}

type tcpState int

const (
	tcpSynRcvd tcpState = iota
	tcpSynSent
	tcpEstablished
	tcpClosing
)

type tcpFlow struct {
	mu         sync.Mutex
	key        string
	mcuMAC     net.HardwareAddr
	mcuIP      net.IP
	mcuPort    uint16
	remoteIP   net.IP
	remotePort uint16
	sndNxt     uint32 // next seq we send to the MCU
	rcvNxt     uint32 // next seq we expect from the MCU
	mss        int
	state      tcpState
	conn       net.Conn
	pending    []byte // MCU data received before the upstream dial finished
	inbound    bool
	synCh      chan error
	mcuFin     bool
	upFin      bool
	last       time.Time
	closed     bool
}

type natEngine struct {
	cfg  natConfig
	dhcp dhcpConfig
	send func(frame []byte) // to the MCU

	mu       sync.Mutex
	udp      map[string]*udpFlow
	tcp      map[string]*tcpFlow
	forwards map[int]*forwardEntry
	ephPort  uint16
	lease    net.IP
	ipid     uint16
	stop     chan struct{}
	once     sync.Once
	Log      func(string)
}

func newNAT(cfg natConfig, send func([]byte)) *natEngine {
	n := &natEngine{
		cfg:      cfg,
		send:     send,
		dhcp:     dhcpConfig{serverIP: cfg.gwIP, leaseIP: cfg.mcuIP, mask: net.IPv4(255, 255, 255, 0), dns: cfg.dns, leaseSec: 3600},
		udp:      map[string]*udpFlow{},
		tcp:      map[string]*tcpFlow{},
		forwards: map[int]*forwardEntry{},
		ephPort:  40000,
		stop:     make(chan struct{}),
		Log:      func(string) {},
	}
	go n.reaper()
	return n
}

func (n *natEngine) Close() {
	n.once.Do(func() { close(n.stop) })
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, e := range n.forwards {
		e.ln.Close()
		delete(n.forwards, k)
	}
	for k, f := range n.udp {
		f.conn.Close()
		delete(n.udp, k)
	}
	for k, f := range n.tcp {
		f.mu.Lock()
		f.closed = true
		if f.conn != nil {
			f.conn.Close()
		}
		if f.synCh != nil {
			select {
			case f.synCh <- errors.New("nat closed"):
			default:
			}
		}
		f.mu.Unlock()
		delete(n.tcp, k)
	}
}

func (n *natEngine) LeaseIP() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lease == nil {
		return ""
	}
	return n.lease.String()
}

func (n *natEngine) nextID() uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ipid++
	return n.ipid
}

func (n *natEngine) toMCU(src net.IP, proto byte, payload []byte) {
	ip := buildIPv4(proto, src, n.cfg.mcuIP, payload, n.nextID())
	n.send(ethFrame(n.cfg.mcuMAC, n.cfg.gwMAC, etherTypeIPv4, ip))
}

// ---- Inbound TCP port forwarding (host 127.0.0.1:<localPort> -> guest 10.77.0.2:<guestPort>) ----

func listenLoopback(guestPort, localPort int) (net.Listener, int, error) {
	tryBind := func(p int) (net.Listener, int, error) {
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			return nil, 0, err
		}
		actual := ln.Addr().(*net.TCPAddr).Port
		return ln, actual, nil
	}
	if localPort > 0 {
		ln, actual, err := tryBind(localPort)
		if err == nil {
			return ln, actual, nil
		}
		// Auto-forward of port 80 -> 8080 falls back through 8081..8099 and then ephemeral so it never fails.
		if guestPort == 80 && localPort == 8080 {
			for p := 8081; p <= 8099; p++ {
				if ln, actual, err := tryBind(p); err == nil {
					return ln, actual, nil
				}
			}
			return tryBind(0)
		}
		return nil, 0, err
	}
	// localPort == 0: pick a convenient default port, falling back to ephemeral.
	if guestPort == 80 {
		for p := 8080; p <= 8099; p++ {
			if ln, actual, err := tryBind(p); err == nil {
				return ln, actual, nil
			}
		}
		return tryBind(0)
	}
	if guestPort >= 1024 && guestPort <= 65535 {
		if ln, actual, err := tryBind(guestPort); err == nil {
			return ln, actual, nil
		}
	}
	return tryBind(0)
}

func (n *natEngine) AddForward(guestPort, localPort int) (portForward, error) {
	if guestPort < 1 || guestPort > 65535 {
		return portForward{}, errors.New("guest_port must be 1..65535")
	}
	if localPort < 0 || localPort > 65535 {
		return portForward{}, errors.New("local_port must be 0..65535")
	}
	n.mu.Lock()
	if existing := n.forwards[guestPort]; existing != nil {
		if localPort == 0 || localPort == existing.localPort {
			pf := portForward{
				GuestPort: existing.guestPort,
				LocalPort: existing.localPort,
				URL:       fmt.Sprintf("http://127.0.0.1:%d", existing.localPort),
			}
			n.mu.Unlock()
			return pf, nil
		}
		existing.ln.Close()
		delete(n.forwards, guestPort)
	}
	n.mu.Unlock()

	ln, actual, err := listenLoopback(guestPort, localPort)
	if err != nil {
		return portForward{}, err
	}
	entry := &forwardEntry{guestPort: guestPort, localPort: actual, ln: ln}
	n.mu.Lock()
	select {
	case <-n.stop:
		n.mu.Unlock()
		ln.Close()
		return portForward{}, errors.New("bridge stopped")
	default:
	}
	if old := n.forwards[guestPort]; old != nil {
		old.ln.Close()
	}
	n.forwards[guestPort] = entry
	n.mu.Unlock()

	go n.acceptForward(entry)
	pf := portForward{
		GuestPort: guestPort,
		LocalPort: actual,
		URL:       fmt.Sprintf("http://127.0.0.1:%d", actual),
	}
	n.Log(fmt.Sprintf("Port forward active: %s -> %s:%d", pf.URL, n.cfg.mcuIP, guestPort))
	return pf, nil
}

func (n *natEngine) RemoveForward(guestPort int) bool {
	n.mu.Lock()
	e := n.forwards[guestPort]
	if e != nil {
		delete(n.forwards, guestPort)
	}
	n.mu.Unlock()
	if e != nil {
		e.ln.Close()
		n.Log(fmt.Sprintf("Port forward removed: guest :%d (was 127.0.0.1:%d)", e.guestPort, e.localPort))
		return true
	}
	return false
}

func (n *natEngine) Forwards() []portForward {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.forwards) == 0 {
		return nil
	}
	out := make([]portForward, 0, len(n.forwards))
	for _, e := range n.forwards {
		out = append(out, portForward{
			GuestPort: e.guestPort,
			LocalPort: e.localPort,
			URL:       fmt.Sprintf("http://127.0.0.1:%d", e.localPort),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GuestPort < out[j].GuestPort })
	return out
}

func (n *natEngine) acceptForward(entry *forwardEntry) {
	for {
		conn, err := entry.ln.Accept()
		if err != nil {
			return
		}
		select {
		case <-n.stop:
			conn.Close()
			return
		default:
		}
		go n.handleInboundConn(conn, uint16(entry.guestPort))
	}
}

func (n *natEngine) allocEphPortLocked(guestPort uint16) (uint16, bool) {
	for i := 0; i < 20000; i++ {
		p := n.ephPort
		n.ephPort++
		if n.ephPort > 60000 || n.ephPort < 40000 {
			n.ephPort = 40000
		}
		if n.tcp[tcpKey(guestPort, n.cfg.gwIP, p)] == nil {
			return p, true
		}
	}
	return 0, false
}

func (n *natEngine) handleInboundConn(conn net.Conn, guestPort uint16) {
	n.mu.Lock()
	if len(n.tcp) >= 128 {
		n.mu.Unlock()
		conn.Close()
		return
	}
	sport, ok := n.allocEphPortLocked(guestPort)
	if !ok {
		n.mu.Unlock()
		conn.Close()
		return
	}
	key := tcpKey(guestPort, n.cfg.gwIP, sport)
	isn := rand.Uint32()
	f := &tcpFlow{
		key:        key,
		mcuMAC:     n.cfg.mcuMAC,
		mcuIP:      append(net.IP(nil), n.cfg.mcuIP...),
		mcuPort:    guestPort,
		remoteIP:   append(net.IP(nil), n.cfg.gwIP...),
		remotePort: sport,
		sndNxt:     isn + 1, // SYN consumes 1 seq
		rcvNxt:     0,
		mss:        1460,
		state:      tcpSynSent,
		conn:       conn,
		inbound:    true,
		synCh:      make(chan error, 1),
		last:       time.Now(),
	}
	n.tcp[key] = f
	n.mu.Unlock()

	sendSYN := func() {
		seg := buildTCP(f.remoteIP, f.mcuIP, f.remotePort, f.mcuPort, isn, 0, tcpSYN, 65535, nil, 1460)
		n.toMCU(f.remoteIP, protoTCP, seg)
	}
	sendSYN()

	// Wait for guest SYN-ACK with two retransmits (covers initial ARP resolution on lwIP).
	retryDelays := []time.Duration{700 * time.Millisecond, 1200 * time.Millisecond, 3100 * time.Millisecond}
	var handshakeErr error
	connected := false
	for i, d := range retryDelays {
		timer := time.NewTimer(d)
		select {
		case err := <-f.synCh:
			timer.Stop()
			handshakeErr = err
			connected = (err == nil)
		case <-n.stop:
			timer.Stop()
			handshakeErr = errors.New("bridge stopped")
		case <-timer.C:
			if i < len(retryDelays)-1 {
				f.mu.Lock()
				stillWaiting := f.state == tcpSynSent && !f.closed
				f.mu.Unlock()
				if stillWaiting {
					sendSYN()
					continue
				}
			}
			handshakeErr = errors.New("timed out waiting for ESP32 SYN-ACK")
		}
		break
	}
	if !connected {
		if handshakeErr != nil {
			n.sendTCPFlow(f, tcpRST, nil, 0)
		}
		n.closeFlow(f)
		return
	}

	// Established: relay host -> guest respecting MSS <= 1460.
	n.pumpConnToMCU(f, conn)
}

func (n *natEngine) pumpConnToMCU(f *tcpFlow, conn net.Conn) {
	f.mu.Lock()
	mss := f.mss
	f.mu.Unlock()
	if mss <= 0 || mss > 1460 {
		mss = 1460
	}
	buf := make([]byte, mss)
	for {
		k, err := conn.Read(buf)
		if k > 0 {
			data := buf[:k]
			n.sendTCPFlow(f, tcpPSH|tcpACK, data, 0)
		}
		if err != nil {
			f.mu.Lock()
			closed := f.closed
			if !closed && err == io.EOF {
				f.upFin = true
			}
			mcuFin := f.mcuFin
			f.mu.Unlock()
			if !closed {
				if err == io.EOF {
					n.sendTCPFlow(f, tcpFIN|tcpACK, nil, 0)
					if mcuFin {
						// Both sides have sent FIN; allow final ACK to settle then clean up.
						time.AfterFunc(2*time.Second, func() { n.closeFlow(f) })
					}
				} else {
					n.sendTCPFlow(f, tcpRST|tcpACK, nil, 0)
					n.closeFlow(f)
				}
			}
			return
		}
	}
}

// Handle processes one Ethernet frame from the MCU.
func (n *natEngine) Handle(f []byte) {
	if !frameFromMCU(f, n.cfg.mcuMAC) {
		return
	}
	switch etherType(f) {
	case etherTypeARP:
		n.handleARP(f[ethHdrLen:])
	case etherTypeIPv4:
		ip, ok := parseIPv4(f[ethHdrLen:])
		if !ok || ip.fragOff != 0 {
			return
		}
		switch ip.proto {
		case protoUDP:
			n.handleUDP(ip)
		case protoTCP:
			n.handleTCP(ip)
		case protoICMP:
			n.handleICMP(f, ip)
		}
	}
}

func (n *natEngine) handleARP(p []byte) {
	a, ok := parseARP(p)
	if !ok || a.op != 1 {
		return
	}
	// Answer for the gateway, and proxy-ARP for any other off-link address the MCU asks about.
	if a.targetIP.Equal(a.senderIP) {
		return // gratuitous ARP
	}
	// lwIP probes the offered address (sender 0.0.0.0, target = lease) before accepting DHCP.
	// Answering that probe makes the guest decline the lease as a duplicate address.
	if n.cfg.mcuIP != nil && a.targetIP.Equal(n.cfg.mcuIP) {
		return
	}
	reply := buildARP(2, n.cfg.gwMAC, a.targetIP, a.senderMAC, a.senderIP)
	n.send(ethFrame(a.senderMAC, n.cfg.gwMAC, etherTypeARP, reply))
}

func (n *natEngine) handleUDP(ip *ipv4Packet) {
	u, ok := parseUDP(ip.payload)
	if !ok {
		return
	}
	if u.dport == 67 && (ip.dst.Equal(net.IPv4bcast) || ip.dst.Equal(n.cfg.gwIP)) {
		req, ok := parseDHCP(u.payload)
		if !ok || !macEqual(req.chaddr, n.cfg.mcuMAC) {
			return
		}
		kind := dhcpAnswer(req, n.dhcp)
		if kind == 0 {
			return
		}
		if kind == dhcpAck {
			n.mu.Lock()
			n.lease = n.cfg.mcuIP
			n.mu.Unlock()
			n.Log(fmt.Sprintf("DHCP ACK: MCU %s leased %s (gateway %s)", n.cfg.mcuMAC, n.cfg.mcuIP, n.cfg.gwIP))
		}
		reply := dhcpReply(req, kind, n.dhcp)
		seg := buildUDP(n.cfg.gwIP, net.IPv4bcast, 67, 68, reply)
		pkt := buildIPv4(protoUDP, n.cfg.gwIP, net.IPv4bcast, seg, n.nextID())
		n.send(ethFrame(broadcastMAC, n.cfg.gwMAC, etherTypeIPv4, pkt))
		return
	}
	dst := ip.dst
	dnsViaGW := dst.Equal(n.cfg.gwIP) && u.dport == 53
	if dnsViaGW {
		dst = upstreamDNS()
	}
	key := fmt.Sprintf("%d/%s:%d", u.sport, dst, u.dport)
	n.mu.Lock()
	flow := n.udp[key]
	if flow == nil {
		if len(n.udp) >= 256 {
			n.mu.Unlock()
			return
		}
		c, err := n.cfg.listenU("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			n.mu.Unlock()
			return
		}
		flow = &udpFlow{conn: c, replyAsGW: dnsViaGW}
		n.udp[key] = flow
		go n.udpReader(flow, ip.src, u.sport, dst, u.dport)
	}
	flow.last = time.Now()
	n.mu.Unlock()
	flow.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	flow.conn.WriteToUDP(u.payload, &net.UDPAddr{IP: dst, Port: int(u.dport)})
}

func (n *natEngine) udpReader(flow *udpFlow, mcuIP net.IP, mcuPort uint16, remote net.IP, remotePort uint16) {
	buf := make([]byte, 2048)
	for {
		flow.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		k, from, err := flow.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		select {
		case <-n.stop:
			return
		default:
		}
		if k > 1472 {
			continue
		}
		src := remote
		sport := remotePort
		if from != nil && from.IP.To4() != nil {
			src = from.IP.To4()
			sport = uint16(from.Port)
		}
		if flow.replyAsGW {
			src = n.cfg.gwIP
			sport = 53
		}
		seg := buildUDP(src, n.cfg.mcuIP, sport, mcuPort, buf[:k])
		n.toMCU(src, protoUDP, seg)
		n.mu.Lock()
		flow.last = time.Now()
		n.mu.Unlock()
	}
}

// ---- TCP ----

func tcpKey(mcuPort uint16, rip net.IP, rport uint16) string {
	return fmt.Sprintf("%d/%s:%d", mcuPort, rip, rport)
}

// sendTCPFlow atomically reads seq/ack, advances sndNxt for payload/SYN/FIN, and sends the segment to the MCU.
func (n *natEngine) sendTCPFlow(f *tcpFlow, flags byte, payload []byte, mss uint16) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	seq := f.sndNxt
	ack := f.rcvNxt
	if len(payload) > 0 {
		f.sndNxt += uint32(len(payload))
	}
	if flags&tcpSYN != 0 {
		f.sndNxt++
	}
	if flags&tcpFIN != 0 {
		f.sndNxt++
	}
	f.last = time.Now()
	src, sport, dst, dport := f.remoteIP, f.remotePort, f.mcuIP, f.mcuPort
	f.mu.Unlock()
	seg := buildTCP(src, dst, sport, dport, seq, ack, flags, 65535, payload, mss)
	n.toMCU(src, protoTCP, seg)
}

func (n *natEngine) handleTCP(ip *ipv4Packet) {
	s, ok := parseTCP(ip.payload, ip.src, ip.dst)
	if !ok || !s.checksumOK {
		return
	}
	key := tcpKey(s.sport, ip.dst, s.dport)
	n.mu.Lock()
	f := n.tcp[key]
	if f == nil {
		if s.flags&tcpSYN == 0 || s.flags&tcpACK != 0 || len(n.tcp) >= 128 {
			n.mu.Unlock()
			if s.flags&tcpRST == 0 {
				n.resetFor(ip, s)
			}
			return
		}
		mss := 1460
		if s.mss != 0 && int(s.mss) < mss {
			mss = int(s.mss)
		}
		f = &tcpFlow{
			key: key, mcuMAC: n.cfg.mcuMAC, mcuIP: append(net.IP(nil), ip.src...), mcuPort: s.sport,
			remoteIP: append(net.IP(nil), ip.dst...), remotePort: s.dport,
			sndNxt: rand.Uint32(), rcvNxt: s.seq + 1, mss: mss, state: tcpSynRcvd, last: time.Now(),
		}
		n.tcp[key] = f
		n.mu.Unlock()
		n.sendTCPFlow(f, tcpSYN|tcpACK, nil, 1460)
		go n.dialUpstream(f)
		return
	}
	f.last = time.Now()
	n.mu.Unlock()

	f.mu.Lock()
	if f.state == tcpSynSent {
		if s.flags&tcpRST != 0 {
			ch := f.synCh
			f.mu.Unlock()
			if ch != nil {
				select {
				case ch <- errors.New("connection refused by ESP32"):
				default:
				}
			}
			n.closeFlow(f)
			return
		}
		if s.flags&(tcpSYN|tcpACK) == (tcpSYN|tcpACK) && s.ack == f.sndNxt {
			f.rcvNxt = s.seq + 1
			if s.mss != 0 && int(s.mss) < f.mss {
				f.mss = int(s.mss)
			}
			f.state = tcpEstablished
			ch := f.synCh
			f.mu.Unlock()
			n.sendTCPFlow(f, tcpACK, nil, 0)
			if ch != nil {
				select {
				case ch <- nil:
				default:
				}
			}
			return
		}
		f.mu.Unlock()
		return
	}

	if s.flags&tcpRST != 0 {
		f.mu.Unlock()
		n.closeFlow(f)
		return
	}
	if f.state == tcpSynRcvd && s.flags&tcpACK != 0 {
		f.state = tcpEstablished
	}
	var forward []byte
	if len(s.payload) > 0 {
		if s.seq == f.rcvNxt {
			forward = append([]byte(nil), s.payload...)
			f.rcvNxt += uint32(len(s.payload))
		}
	}
	fin := s.flags&tcpFIN != 0 && !f.mcuFin && s.seq+uint32(len(s.payload)) == f.rcvNxt
	if fin {
		f.mcuFin = true
		f.rcvNxt++
	}
	conn := f.conn
	bothFin := f.mcuFin && f.upFin
	if len(forward) > 0 && conn == nil {
		f.pending = append(f.pending, forward...)
		forward = nil
	}
	f.mu.Unlock()

	if len(s.payload) > 0 || fin {
		n.sendTCPFlow(f, tcpACK, nil, 0)
	}
	if len(forward) > 0 && conn != nil {
		conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := conn.Write(forward); err != nil {
			n.closeFlow(f)
			return
		}
	}
	if fin {
		if conn != nil {
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
		}
		if bothFin {
			time.AfterFunc(2*time.Second, func() { n.closeFlow(f) })
		}
	}
}

func (n *natEngine) resetFor(ip *ipv4Packet, s *tcpSegment) {
	var seg []byte
	if s.flags&tcpACK != 0 {
		seg = buildTCP(ip.dst, ip.src, s.dport, s.sport, s.ack, 0, tcpRST, 0, nil, 0)
	} else {
		seg = buildTCP(ip.dst, ip.src, s.dport, s.sport, 0, s.seq+uint32(len(s.payload))+1, tcpRST|tcpACK, 0, nil, 0)
	}
	n.toMCU(ip.dst, protoTCP, seg)
}

func (n *natEngine) dialUpstream(f *tcpFlow) {
	addr := net.JoinHostPort(f.remoteIP.String(), fmt.Sprint(f.remotePort))
	conn, err := n.cfg.dial("tcp4", addr, 8*time.Second)
	if err != nil {
		n.sendTCPFlow(f, tcpRST|tcpACK, nil, 0)
		n.closeFlow(f)
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		conn.Close()
		return
	}
	f.conn = conn
	pending := f.pending
	f.pending = nil
	finPending := f.mcuFin
	f.mu.Unlock()
	if len(pending) > 0 {
		if _, err := conn.Write(pending); err != nil {
			n.closeFlow(f)
			return
		}
	}
	if finPending {
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}
	n.pumpConnToMCU(f, conn)
}

func (n *natEngine) closeFlow(f *tcpFlow) {
	f.mu.Lock()
	f.closed = true
	if f.conn != nil {
		f.conn.Close()
	}
	f.mu.Unlock()
	n.mu.Lock()
	delete(n.tcp, f.key)
	n.mu.Unlock()
}

func (n *natEngine) reaper() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-n.stop:
			return
		case now := <-t.C:
			n.mu.Lock()
			for k, f := range n.udp {
				if now.Sub(f.last) > 90*time.Second {
					f.conn.Close()
					delete(n.udp, k)
				}
			}
			var stale []*tcpFlow
			for _, f := range n.tcp {
				if now.Sub(f.last) > 10*time.Minute {
					stale = append(stale, f)
				}
			}
			n.mu.Unlock()
			for _, f := range stale {
				n.closeFlow(f)
			}
		}
	}
}

// ---- ICMP echo ----

func (n *natEngine) handleICMP(f []byte, ip *ipv4Packet) {
	p := ip.payload
	if len(p) < 8 || p[0] != 8 { // echo request only
		return
	}
	go func(dst net.IP, req []byte, mcu net.HardwareAddr) {
		reply, err := icmpEcho(dst, req)
		if err != nil || reply == nil {
			return
		}
		n.toMCU(dst, protoICMP, reply)
	}(append(net.IP(nil), ip.dst...), append([]byte(nil), p...), net.HardwareAddr(append([]byte(nil), f[6:12]...)))
}

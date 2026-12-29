package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// TestNATInboundPortForward verifies host -> guest TCP port forwarding through natEngine:
// SYN from 10.77.0.1:<eph> -> 10.77.0.2:80, simulated guest SYN-ACK, HTTP request/response, FIN cleanup.
func TestNATInboundPortForward(t *testing.T) {
	cfg := defaultNATConfig(testMCU)
	toGuest := make(chan []byte, 64)
	n := newNAT(cfg, func(f []byte) {
		cp := append([]byte(nil), f...)
		toGuest <- cp
	})
	defer n.Close()

	pf, err := n.AddForward(80, 0)
	if err != nil {
		t.Fatalf("AddForward failed: %v", err)
	}
	if pf.GuestPort != 80 || pf.LocalPort == 0 || !strings.HasPrefix(pf.URL, "http://127.0.0.1:") {
		t.Fatalf("unexpected forward: %+v", pf)
	}

	// Simulated guest TCP server on 10.77.0.2:80 responding to HTTP GET /
	guestErr := make(chan error, 1)
	go func() {
		var guestSeq uint32 = 50000
		var guestAck uint32
		var hostPort uint16
		var reqBuf bytes.Buffer
		responded := false
		deadline := time.After(5 * time.Second)
		for {
			select {
			case <-deadline:
				guestErr <- fmt.Errorf("guest timed out (responded=%v)", responded)
				return
			case f := <-toGuest:
				if etherType(f) != etherTypeIPv4 {
					continue
				}
				ip, ok := parseIPv4(f[ethHdrLen:])
				if !ok || ip.proto != protoTCP {
					continue
				}
				seg, ok := parseTCP(ip.payload, ip.src, ip.dst)
				if !ok || !seg.checksumOK {
					guestErr <- fmt.Errorf("bad TCP checksum from NAT")
					return
				}
				if seg.dport != 80 {
					continue
				}
				if seg.flags&tcpSYN != 0 && seg.flags&tcpACK == 0 {
					hostPort = seg.sport
					guestAck = seg.seq + 1
					synAck := buildTCP(cfg.mcuIP, cfg.gwIP, 80, hostPort, guestSeq, guestAck, tcpSYN|tcpACK, 65535, nil, 1460)
					guestSeq++
					pkt := buildIPv4(protoTCP, cfg.mcuIP, cfg.gwIP, synAck, 1)
					n.Handle(ethFrame(cfg.gwMAC, testMCU, etherTypeIPv4, pkt))
					continue
				}
				if len(seg.payload) > 0 {
					reqBuf.Write(seg.payload)
					guestAck = seg.seq + uint32(len(seg.payload))
					if !responded && strings.Contains(reqBuf.String(), "\r\n\r\n") {
						responded = true
						body := "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nHELLO FROM ESP32"
						respSeg := buildTCP(cfg.mcuIP, cfg.gwIP, 80, hostPort, guestSeq, guestAck, tcpPSH|tcpACK, 65535, []byte(body), 0)
						guestSeq += uint32(len(body))
						n.Handle(ethFrame(cfg.gwMAC, testMCU, etherTypeIPv4, buildIPv4(protoTCP, cfg.mcuIP, cfg.gwIP, respSeg, 2)))

						finSeg := buildTCP(cfg.mcuIP, cfg.gwIP, 80, hostPort, guestSeq, guestAck, tcpFIN|tcpACK, 65535, nil, 0)
						guestSeq++
						n.Handle(ethFrame(cfg.gwMAC, testMCU, etherTypeIPv4, buildIPv4(protoTCP, cfg.mcuIP, cfg.gwIP, finSeg, 3)))
						guestErr <- nil
						return
					}
				}
			}
		}
	}()

	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", pf.LocalPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local forward failed: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if !strings.Contains(string(raw), "HELLO FROM ESP32") {
		t.Fatalf("unexpected HTTP response: %q", string(raw))
	}
	if err := <-guestErr; err != nil {
		t.Fatalf("guest error: %v", err)
	}
}

// TestForwardEndpointAndFallbackReason verifies /forward origin/pairing checks, custom ports, and /status fields.
func TestForwardEndpointAndFallbackReason(t *testing.T) {
	a := newApp()
	a.forceNAT = true
	h := a.handler()
	good := "https://opensourcebox.com"

	if rec := doReq(h, "POST", "/forward", good, `{"guest_port":8000}`); rec.Code != 403 {
		t.Fatalf("unpaired /forward = %d", rec.Code)
	}
	if rec := doReq(h, "POST", "/forward", "https://evil.example", `{"guest_port":8000}`); rec.Code != 403 {
		t.Fatalf("evil origin /forward = %d", rec.Code)
	}

	rec := doReq(h, "POST", "/pair", good, fmt.Sprintf(`{"code":%q}`, a.code))
	if rec.Code != 200 {
		t.Fatalf("pair failed: %d", rec.Code)
	}

	rec = doReq(h, "GET", "/status", good, "")
	var st map[string]any
	json.Unmarshal(rec.Body.Bytes(), &st)
	if st["fallback_reason"] != "Forced NAT in tray" {
		t.Fatalf("expected fallback_reason Forced NAT in tray, got %v", st["fallback_reason"])
	}

	cfg := defaultNATConfig(testMCU)
	nat := newNAT(cfg, func([]byte) {})
	defer nat.Close()
	br := &bridgeRun{
		info:   runInfo{SID: "s1", MAC: testMCU.String(), Mode: "nat", FallbackReason: "Forced NAT in tray"},
		nat:    nat,
		mcu:    testMCU,
		stopCh: make(chan struct{}),
	}
	a.mu.Lock()
	a.runs["s1"] = br
	a.mu.Unlock()

	rec = doReq(h, "POST", "/forward", good, `{"run_id":"s1","guest_port":8000}`)
	if rec.Code != 200 {
		t.Fatalf("/forward add failed: %d %s", rec.Code, rec.Body.String())
	}
	var addResp struct {
		OK       bool          `json:"ok"`
		Forward  portForward   `json:"forward"`
		Forwards []portForward `json:"forwards"`
	}
	json.Unmarshal(rec.Body.Bytes(), &addResp)
	if !addResp.OK || addResp.Forward.GuestPort != 8000 || addResp.Forward.LocalPort == 0 || len(addResp.Forwards) != 1 {
		t.Fatalf("bad /forward add response: %+v", addResp)
	}

	rec = doReq(h, "GET", "/status", good, "")
	if !strings.Contains(rec.Body.String(), `"guest_port":8000`) {
		t.Fatalf("/status missing forwards: %s", rec.Body.String())
	}

	rec = doReq(h, "POST", "/forward", good, `{"run_id":"s1","guest_port":8000,"remove":true}`)
	if rec.Code != 200 || len(nat.Forwards()) != 0 {
		t.Fatalf("/forward remove failed: %d %s", rec.Code, rec.Body.String())
	}
}

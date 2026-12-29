package main

// osb-bridge: companion app that bridges a simulated ESP32 in Open Source Box to this computer's LAN.
//   Ethernet: Layer-2 frames go straight onto the wired adapter (Npcap on Windows, AF_PACKET on Linux),
//             so the MCU gets an address from the real router by DHCP.
//   Wi-Fi:    L3 NAT fallback in user space; the MCU gets 10.77.0.2 from osb-bridge, with automatic
//             inbound TCP port forwarding (ESP32 :80 -> http://127.0.0.1:8080).
// The Workbench page pairs with the local API on 127.0.0.1:47621.

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const version = "0.2.0"

type adapter struct {
	Name     string `json:"name"`
	Desc     string `json:"desc"`
	WiFi     bool   `json:"wifi"`
	Up       bool   `json:"up"`
	Hardware string `json:"mac"`
}

type l2Device interface {
	ReadFrame() ([]byte, error)
	WriteFrame([]byte) error
	Close() error
	HWAddr() net.HardwareAddr
}

type runInfo struct {
	SID            string        `json:"sid"`
	MAC            string        `json:"mac"`
	Mode           string        `json:"mode"`
	IP             string        `json:"ip"`
	FallbackReason string        `json:"fallback_reason,omitempty"`
	Forwards       []portForward `json:"forwards,omitempty"`
	// Frames dropped by the local filter, by direction and reason. Counts only; payloads are never logged.
	Dropped map[string]uint64 `json:"dropped,omitempty"`
}

type bridgeRun struct {
	info   runInfo
	ws     *wsConn
	dev    l2Device
	nat    *natEngine
	mcu    net.HardwareAddr
	stopCh chan struct{}
	once   sync.Once

	dropMu sync.Mutex
	drops  map[string]uint64
}

// noteDrop counts a filtered frame ("to_lan:" guest frames from the server, "from_lan:" frames from the LAN)
// and logs the first drop of each kind. Only the reason and count are logged, never the frame.
func (br *bridgeRun) noteDrop(dir, reason string) {
	key := dir + ":" + reason
	br.dropMu.Lock()
	if br.drops == nil {
		br.drops = map[string]uint64{}
	}
	br.drops[key]++
	n := br.drops[key]
	br.dropMu.Unlock()
	if n == 1 {
		log.Printf("MCU %s: dropped %s frame (%s); further drops of this kind are counted only", br.mcu, dir, reason)
	}
}

func (br *bridgeRun) dropCounts() map[string]uint64 {
	br.dropMu.Lock()
	defer br.dropMu.Unlock()
	if len(br.drops) == 0 {
		return nil
	}
	out := make(map[string]uint64, len(br.drops))
	for k, v := range br.drops {
		out[k] = v
	}
	return out
}

type app struct {
	mu        sync.Mutex
	code      string
	paired    map[string]bool // Origin -> paired
	tokens    map[string]bool // local session tokens handed to paired pages
	runs      map[string]*bridgeRun
	adapter   string
	forceNAT  bool
	logLines  []string
	statusTxt string
	onChange  func()
}

func newApp() *app {
	return &app{code: newCode(), paired: map[string]bool{}, tokens: map[string]bool{}, runs: map[string]*bridgeRun{}, statusTxt: "Idle"}
}

func newCode() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1000000))
	return fmt.Sprintf("%06d", n.Int64())
}

func randToken() string {
	var b [24]byte
	rand.Read(b[:])
	return fmt.Sprintf("%x", b[:])
}

func (a *app) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + " " + fmt.Sprintf(format, args...)
	log.Print(line)
	a.mu.Lock()
	a.logLines = append(a.logLines, line)
	if len(a.logLines) > 200 {
		a.logLines = a.logLines[len(a.logLines)-200:]
	}
	a.mu.Unlock()
}

func (a *app) notifyChange() {
	a.mu.Lock()
	cb := a.onChange
	a.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (a *app) setStatus(s string) {
	a.mu.Lock()
	a.statusTxt = s
	cb := a.onChange
	a.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (a *app) status() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.statusTxt
}

// computeFallbackReason explains why NAT mode will be (or is being) used instead of L2 Ethernet.
func computeFallbackReason(forceNAT bool, reqMode, link string, npcapOK bool) string {
	if forceNAT {
		return "Forced NAT in tray"
	}
	if reqMode == "nat" {
		return "NAT mode requested"
	}
	if link == "wifi" {
		return "Wi-Fi adapter (802.11 requires NAT)"
	}
	if link != "ethernet" {
		return "No active wired Ethernet adapter"
	}
	if !npcapOK {
		return "Npcap not installed"
	}
	return ""
}

// ---- origin allowlist ----

func originAllowed(origin string) bool {
	if origin == "https://opensourcebox.com" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "localhost"
}

func (a *app) cors(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || !originAllowed(origin) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return false
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Vary", "Origin")
	h.Set("Access-Control-Allow-Private-Network", "true")
	h.Set("Cache-Control", "no-store")
	if r.Method == http.MethodOptions {
		h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "content-type, x-osb-token")
		w.WriteHeader(http.StatusNoContent)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (a *app) isPaired(r *http.Request) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.paired[r.Header.Get("Origin")]
}

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if !a.cors(w, r) {
			return
		}
		a.mu.Lock()
		runs := []runInfo{}
		for _, br := range a.runs {
			info := br.info
			if br.nat != nil {
				if ip := br.nat.LeaseIP(); ip != "" {
					info.IP = ip
				}
				info.Forwards = br.nat.Forwards()
			}
			info.Dropped = br.dropCounts()
			runs = append(runs, info)
		}
		sel, forceNAT := a.adapter, a.forceNAT
		a.mu.Unlock()
		ad, link := pickAdapter(sel)
		npcap, why := npcapAvailable()
		fbReason := computeFallbackReason(forceNAT, "", link, npcap)
		writeJSON(w, 200, map[string]any{
			"app":             "osb-bridge",
			"version":         version,
			"paired":          a.isPaired(r),
			"runs":            runs,
			"iface":           ad.Desc,
			"link":            link,
			"npcap":           npcap,
			"npcap_note":      why,
			"fallback_reason": fbReason,
			"adapters":        listAdapters(),
		})
	})
	mux.HandleFunc("/pair", func(w http.ResponseWriter, r *http.Request) {
		if !a.cors(w, r) {
			return
		}
		var body struct {
			Code string `json:"code"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body)
		a.mu.Lock()
		ok := strings.TrimSpace(body.Code) == a.code
		if ok {
			a.paired[r.Header.Get("Origin")] = true
			a.code = newCode() // one-time code
		}
		a.mu.Unlock()
		if !ok {
			a.logf("pairing refused for %s", r.Header.Get("Origin"))
			writeJSON(w, 403, map[string]any{"ok": false, "error": "wrong pairing code"})
			return
		}
		a.logf("paired with %s", r.Header.Get("Origin"))
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("/attach", func(w http.ResponseWriter, r *http.Request) {
		if !a.cors(w, r) {
			return
		}
		if !a.isPaired(r) {
			writeJSON(w, 403, map[string]any{"ok": false, "error": "not paired"})
			return
		}
		var body struct {
			WSURL string `json:"wsUrl"`
			Token string `json:"token"`
			MAC   string `json:"mac"`
			Mode  string `json:"mode"`
			SID   string `json:"sid"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad request"})
			return
		}
		mode, forwards, fbReason, err := a.attach(body.WSURL, body.Token, body.MAC, body.Mode, body.SID)
		if err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		resp := map[string]any{"ok": true, "mode": mode}
		if len(forwards) > 0 {
			resp["forwards"] = forwards
		}
		if fbReason != "" {
			resp["fallback_reason"] = fbReason
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("/forward", func(w http.ResponseWriter, r *http.Request) {
		if !a.cors(w, r) {
			return
		}
		if !a.isPaired(r) {
			writeJSON(w, 403, map[string]any{"ok": false, "error": "not paired"})
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"ok": false, "error": "method not allowed"})
			return
		}
		var body struct {
			RunID     string `json:"run_id"`
			SID       string `json:"sid"`
			GuestPort int    `json:"guest_port"`
			LocalPort int    `json:"local_port"`
			Remove    bool   `json:"remove"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad request"})
			return
		}
		id := body.RunID
		if id == "" {
			id = body.SID
		}
		br := a.findRun(id)
		if br == nil {
			writeJSON(w, 404, map[string]any{"ok": false, "error": "no active bridged run"})
			return
		}
		if br.nat == nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "port forwarding is only needed in Wi-Fi NAT mode"})
			return
		}
		if body.Remove {
			removed := br.nat.RemoveForward(body.GuestPort)
			a.notifyChange()
			writeJSON(w, 200, map[string]any{"ok": true, "removed": removed, "forwards": br.nat.Forwards()})
			return
		}
		pf, err := br.nat.AddForward(body.GuestPort, body.LocalPort)
		if err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		a.notifyChange()
		writeJSON(w, 200, map[string]any{"ok": true, "forward": pf, "forwards": br.nat.Forwards()})
	})
	mux.HandleFunc("/detach", func(w http.ResponseWriter, r *http.Request) {
		if !a.cors(w, r) {
			return
		}
		if !a.isPaired(r) {
			writeJSON(w, 403, map[string]any{"ok": false, "error": "not paired"})
			return
		}
		var body struct {
			SID string `json:"sid"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body)
		a.detach(body.SID)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	return mux
}

func (a *app) findRun(id string) *bridgeRun {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id != "" {
		if br := a.runs[id]; br != nil {
			return br
		}
	}
	for _, br := range a.runs {
		return br
	}
	return nil
}

// wsURLAllowed: the bridge socket must go to Open Source Box (or local dev), never to an arbitrary host.
func wsURLAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if u.Scheme == "wss" && h == "opensourcebox.com" {
		return strings.Contains(u.Path, "/ws/lan-bridge/")
	}
	if u.Scheme == "ws" && (h == "127.0.0.1" || h == "localhost") {
		return strings.Contains(u.Path, "/ws/lan-bridge/")
	}
	return false
}

func pickAdapter(sel string) (adapter, string) {
	ads := listAdapters()
	var chosen *adapter
	for i := range ads {
		if sel != "" && (ads[i].Name == sel || ads[i].Desc == sel) {
			chosen = &ads[i]
			break
		}
	}
	if chosen == nil {
		// Prefer an up wired adapter; otherwise an up Wi-Fi adapter.
		for i := range ads {
			if ads[i].Up && !ads[i].WiFi {
				chosen = &ads[i]
				break
			}
		}
		for i := range ads {
			if chosen == nil && ads[i].Up && ads[i].WiFi {
				chosen = &ads[i]
			}
		}
	}
	if chosen == nil {
		return adapter{Desc: "none"}, "none"
	}
	if chosen.WiFi {
		return *chosen, "wifi"
	}
	return *chosen, "ethernet"
}

func parseMAC(s string) (net.HardwareAddr, error) {
	m, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(m) != 6 {
		return nil, errors.New("bad MAC")
	}
	if m[0]&1 == 1 || m[0]&2 == 0 || m[0] != 0x02 || m[1] != 0x05 || m[2] != 0xb0 {
		return nil, errors.New("MAC must be a locally administered unicast 02:05:B0:xx:xx:xx address")
	}
	return m, nil
}

func (a *app) attach(wsURL, token, macText, mode, sid string) (string, []portForward, string, error) {
	if !wsURLAllowed(wsURL) {
		return "", nil, "", errors.New("wsUrl must be the Open Source Box LAN bridge endpoint")
	}
	mcu, err := parseMAC(macText)
	if err != nil {
		return "", nil, "", err
	}
	if token == "" {
		return "", nil, "", errors.New("missing token")
	}
	a.mu.Lock()
	sel, forceNAT := a.adapter, a.forceNAT
	a.mu.Unlock()
	ad, link := pickAdapter(sel)
	npcapOK, npcapWhy := npcapAvailable()
	fbReason := computeFallbackReason(forceNAT, mode, link, npcapOK)
	useNAT := fbReason != ""
	if !npcapOK && link == "ethernet" && !forceNAT && mode != "nat" {
		a.logf("%s", npcapWhy)
	}
	ws, err := wsDial(wsURL, 15*time.Second)
	if err != nil {
		return "", nil, "", fmt.Errorf("cannot reach the simulator: %v", err)
	}
	hello, _ := json.Marshal(map[string]string{"token": token})
	if err := ws.WriteBinary(packMsg(msgCtrl, 0, hello)); err != nil {
		ws.Close()
		return "", nil, "", err
	}
	br := &bridgeRun{ws: ws, mcu: mcu, stopCh: make(chan struct{})}
	modeName := "ethernet"
	if useNAT {
		modeName = "nat"
		cfg := defaultNATConfig(mcu)
		br.nat = newNAT(cfg, func(f []byte) { ws.WriteBinary(packMsg(msgFrame, 0, f)) })
		br.nat.Log = func(s string) { a.logf("%s", s) }
		if _, ferr := br.nat.AddForward(80, 8080); ferr != nil {
			a.logf("auto-forward :80 failed: %v", ferr)
		}
	} else {
		dev, err := openL2(ad.Name)
		if err != nil {
			fbReason = fmt.Sprintf("Ethernet capture unavailable (%v)", err)
			a.logf("Ethernet mode unavailable (%v); falling back to NAT", err)
			modeName = "nat"
			cfg := defaultNATConfig(mcu)
			br.nat = newNAT(cfg, func(f []byte) { ws.WriteBinary(packMsg(msgFrame, 0, f)) })
			br.nat.Log = func(s string) { a.logf("%s", s) }
			if _, ferr := br.nat.AddForward(80, 8080); ferr != nil {
				a.logf("auto-forward :80 failed: %v", ferr)
			}
		} else {
			br.dev = dev
		}
	}
	var fwds []portForward
	if br.nat != nil {
		fwds = br.nat.Forwards()
	}
	br.info = runInfo{
		SID:            sid,
		MAC:            mcu.String(),
		Mode:           modeName,
		FallbackReason: fbReason,
		Forwards:       fwds,
	}
	a.mu.Lock()
	if old := a.runs[sid]; old != nil {
		a.mu.Unlock()
		a.stopRun(old)
		a.mu.Lock()
	}
	a.runs[sid] = br
	a.mu.Unlock()
	go a.pumpServer(br)
	if br.dev != nil {
		go a.pumpL2(br)
	}
	go a.keepalive(br)
	if modeName == "ethernet" {
		a.setStatus("Bridged (Ethernet)")
		a.logf("MCU %s bridged to %s (Ethernet, router DHCP)", mcu, ad.Desc)
	} else {
		a.setStatus("Bridged (Wi-Fi NAT)")
		a.logf("MCU %s bridged via NAT (%s); ESP32 IP 10.77.0.2", mcu, fbReason)
	}
	return modeName, fwds, fbReason, nil
}

func (a *app) pumpServer(br *bridgeRun) {
	defer a.stopRun(br)
	for {
		op, data, err := br.ws.ReadMessage()
		if err != nil {
			return
		}
		if op != 2 {
			continue
		}
		kind, _, payload, err := unpackMsg(data)
		if err != nil {
			continue
		}
		switch kind {
		case msgFrame:
			// Defense in depth: re-check every server frame here before it reaches the NIC or the NAT.
			if why := guestFrameReason(payload, br.mcu); why != "" {
				br.noteDrop("to_lan", why)
				continue
			}
			if br.nat != nil {
				br.nat.Handle(payload)
			} else if br.dev != nil {
				// Put the frame on the LAN with the MCU's own source MAC.
				if err := br.dev.WriteFrame(payload); err != nil {
					a.logf("LAN send failed: %v", err)
				}
			}
		case msgCtrl:
			var c map[string]any
			if json.Unmarshal(payload, &c) == nil {
				if c["t"] == "error" {
					a.logf("server refused the bridge: %v", c["reason"])
					return
				}
				if mac, ok := c["mac"].(string); ok && mac != "" {
					a.logf("server hello: MCU MAC %s", mac)
				}
			}
		}
	}
}

func (a *app) pumpL2(br *bridgeRun) {
	for {
		f, err := br.dev.ReadFrame()
		if err != nil {
			return
		}
		select {
		case <-br.stopCh:
			return
		default:
		}
		if why := lanFrameReason(f, br.mcu); why != "" {
			br.noteDrop("from_lan", why)
			continue
		}
		if ip := dhcpAckIP(f, br.mcu); ip != "" {
			a.mu.Lock()
			br.info.IP = ip
			a.mu.Unlock()
			a.logf("MCU %s got router DHCP address %s", br.mcu, ip)
			a.notifyChange()
		}
		br.ws.WriteBinary(packMsg(msgFrame, 0, f))
	}
}

func (a *app) keepalive(br *bridgeRun) {
	t := time.NewTicker(25 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-br.stopCh:
			return
		case <-t.C:
			if br.ws.Ping() != nil {
				return
			}
		}
	}
}

func (a *app) stopRun(br *bridgeRun) {
	br.once.Do(func() {
		close(br.stopCh)
		br.ws.Close()
		if br.dev != nil {
			br.dev.Close()
		}
		if br.nat != nil {
			br.nat.Close()
		}
		a.mu.Lock()
		for k, v := range a.runs {
			if v == br {
				delete(a.runs, k)
			}
		}
		left := len(a.runs)
		a.mu.Unlock()
		a.logf("MCU %s unbridged", br.mcu)
		if left == 0 {
			a.setStatus("Idle")
		} else {
			a.notifyChange()
		}
	})
}

func (a *app) detach(sid string) {
	a.mu.Lock()
	var list []*bridgeRun
	for k, v := range a.runs {
		if sid == "" || k == sid {
			list = append(list, v)
		}
	}
	a.mu.Unlock()
	for _, br := range list {
		a.stopRun(br)
	}
}

func main() {
	addr := flag.String("listen", "127.0.0.1:47621", "local pairing address (loopback only)")
	ad := flag.String("adapter", "", "adapter name to use (default: auto)")
	nat := flag.Bool("nat", false, "force the NAT fallback even on Ethernet")
	noTray := flag.Bool("no-tray", false, "console only (no Windows tray icon)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("osb-bridge", version)
		return
	}
	setupStoreLogging()
	host, _, err := net.SplitHostPort(*addr)
	if err != nil || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
		showStartupError("osb-bridge only listens on loopback (127.0.0.1)")
		os.Exit(2)
	}
	a := newApp()
	a.adapter, a.forceNAT = *ad, *nat
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		showStartupError(fmt.Sprintf("OSB Bridge could not start on %s: %v\n\nIf OSB Bridge is already running, look for its icon in the system tray.", *addr, err))
		os.Exit(1)
	}
	fmt.Printf("osb-bridge %s listening on http://%s\n", version, *addr)
	fmt.Printf("Pairing code: %s\n", a.code)
	chosen, link := pickAdapter(*ad)
	fmt.Printf("Adapter: %s (%s)\n", chosen.Desc, link)
	if ok, why := npcapAvailable(); !ok {
		fmt.Println(why)
	}
	srv := &http.Server{Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	runUI(a, !*noTray)
}

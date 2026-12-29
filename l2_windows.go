//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"unsafe"
)

// Npcap / WinPcap API loaded at run time from %SystemRoot%\System32\Npcap\wpcap.dll first,
// then falling back to bare wpcap.dll. No CGO.
var (
	wpcapOnce    sync.Once
	wpcapErr     error
	pFindAllDevs *syscall.Proc
	pFreeAllDevs *syscall.Proc
	pOpenLive    *syscall.Proc
	pNextEx      *syscall.Proc
	pSendPacket  *syscall.Proc
	pClose       *syscall.Proc
	pGetErr      *syscall.Proc
)

func getSystemDirectory() string {
	k32 := syscall.NewLazyDLL("kernel32.dll")
	pGetSysDir := k32.NewProc("GetSystemDirectoryW")
	buf := make([]uint16, 260)
	n, _, _ := pGetSysDir.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) >= len(buf) {
		return `C:\Windows\System32`
	}
	return syscall.UTF16ToString(buf[:n])
}

func loadWpcapDLL() (*syscall.DLL, error) {
	const loadWithAlteredSearchPath = 0x00000008
	k32 := syscall.NewLazyDLL("kernel32.dll")
	pLoadLibEx := k32.NewProc("LoadLibraryExW")
	pSetDllDir := k32.NewProc("SetDllDirectoryW")

	npcapDir := getSystemDirectory() + `\Npcap`
	npcapPath := npcapDir + `\wpcap.dll`

	// Try System32\Npcap\wpcap.dll with LOAD_WITH_ALTERED_SEARCH_PATH so Packet.dll resolves from the same folder.
	if p, err := syscall.UTF16PtrFromString(npcapPath); err == nil {
		h, _, _ := pLoadLibEx.Call(uintptr(unsafe.Pointer(p)), 0, loadWithAlteredSearchPath)
		if h != 0 {
			return &syscall.DLL{Name: npcapPath, Handle: syscall.Handle(h)}, nil
		}
	}
	// Secondary attempt: add System32\Npcap to DLL search order and load wpcap.dll.
	if d, err := syscall.UTF16PtrFromString(npcapDir); err == nil {
		pSetDllDir.Call(uintptr(unsafe.Pointer(d)))
		if dll, err := syscall.LoadDLL(npcapPath); err == nil {
			return dll, nil
		}
	}
	// Fallback: WinPcap / WinPcap-compatible mode in System32\wpcap.dll.
	return syscall.LoadDLL("wpcap.dll")
}

func initWpcap() error {
	wpcapOnce.Do(func() {
		dll, err := loadWpcapDLL()
		if err != nil {
			wpcapErr = err
			return
		}
		find := func(name string) (*syscall.Proc, error) {
			return dll.FindProc(name)
		}
		if pFindAllDevs, wpcapErr = find("pcap_findalldevs"); wpcapErr != nil {
			return
		}
		if pFreeAllDevs, wpcapErr = find("pcap_freealldevs"); wpcapErr != nil {
			return
		}
		if pOpenLive, wpcapErr = find("pcap_open_live"); wpcapErr != nil {
			return
		}
		if pNextEx, wpcapErr = find("pcap_next_ex"); wpcapErr != nil {
			return
		}
		if pSendPacket, wpcapErr = find("pcap_sendpacket"); wpcapErr != nil {
			return
		}
		if pClose, wpcapErr = find("pcap_close"); wpcapErr != nil {
			return
		}
		pGetErr, _ = find("pcap_geterr")
	})
	return wpcapErr
}

func npcapAvailable() (bool, string) {
	if err := initWpcap(); err != nil {
		return false, "Npcap is not installed. Install it from https://npcap.com/ for wired Ethernet DHCP, or use Wi-Fi NAT (no driver needed)."
	}
	return true, ""
}

// pcap_if layout on 64-bit Windows: next*, name*, description*, addresses*, flags.
type pcapIf struct {
	next  *pcapIf
	name  *byte
	desc  *byte
	addrs uintptr
	flags uint32
}

type pcapPkthdr struct {
	tsSec  int32
	tsUsec int32
	caplen uint32
	length uint32
}

func cstr(p *byte) string {
	if p == nil {
		return ""
	}
	var b []byte
	for i := uintptr(0); ; i++ {
		c := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

type winL2 struct {
	h   uintptr
	mac net.HardwareAddr
	mu  sync.Mutex
}

func openL2(name string) (l2Device, error) {
	if ok, why := npcapAvailable(); !ok {
		return nil, errors.New(why)
	}
	nm, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	errbuf := make([]byte, 256)
	h, _, _ := pOpenLive.Call(uintptr(unsafe.Pointer(nm)), 65536, 1 /* promiscuous */, 10 /* ms */, uintptr(unsafe.Pointer(&errbuf[0])))
	if h == 0 {
		return nil, fmt.Errorf("Npcap could not open %s: %s", name, cstr(&errbuf[0]))
	}
	var mac net.HardwareAddr
	for _, ifi := range windowsInterfaces() {
		if ifi.pcapName == name {
			mac = ifi.mac
		}
	}
	return &winL2{h: h, mac: mac}, nil
}

func (w *winL2) ReadFrame() ([]byte, error) {
	for {
		var hdr *pcapPkthdr
		var data *byte
		r, _, _ := pNextEx.Call(w.h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(r) {
		case 1:
			n := int(hdr.caplen)
			out := make([]byte, n)
			copy(out, unsafe.Slice(data, n))
			return out, nil
		case 0:
			continue // timeout
		default:
			return nil, errors.New("Npcap capture ended")
		}
	}
}

func (w *winL2) WriteFrame(f []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, _, _ := pSendPacket.Call(w.h, uintptr(unsafe.Pointer(&f[0])), uintptr(len(f)))
	if int32(r) != 0 {
		return errors.New("Npcap send failed")
	}
	return nil
}

func (w *winL2) Close() error {
	pClose.Call(w.h)
	return nil
}

func (w *winL2) HWAddr() net.HardwareAddr { return w.mac }

//go:build windows

package main

import (
	"net"
	"syscall"
	"unsafe"
)

var (
	iphlpapi         = syscall.NewLazyDLL("iphlpapi.dll")
	pGetAdaptersAddr = iphlpapi.NewProc("GetAdaptersAddresses")
)

// IP_ADAPTER_ADDRESSES_LH (amd64), only the fields we read, at their fixed offsets.
type winAdapter struct {
	pcapName string
	mac      net.HardwareAddr
	a        adapter
}

func windowsInterfaces() []winAdapter {
	const (
		afUnspec         = 0
		ghpSkipAnycast   = 0x2
		ghpSkipMulticast = 0x4
		ghpSkipDNSServer = 0x8
		ifTypeEthernet   = 6
		ifTypeIEEE80211  = 71
		ifOperStatusUp   = 1
	)
	flags := uintptr(ghpSkipAnycast | ghpSkipMulticast | ghpSkipDNSServer)
	size := uint32(16 * 1024)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		r, _, _ := pGetAdaptersAddr.Call(afUnspec, flags, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
		if r == 0 {
			break
		}
		if r != 111 { // ERROR_BUFFER_OVERFLOW
			return nil
		}
	}
	var out []winAdapter
	for p := unsafe.Pointer(&buf[0]); p != nil; {
		next := *(**byte)(unsafe.Add(p, 8))
		adapterName := *(**byte)(unsafe.Add(p, 16))
		friendly := *(**uint16)(unsafe.Add(p, 72))
		physLen := *(*uint32)(unsafe.Add(p, 92))
		ifType := *(*uint32)(unsafe.Add(p, 100))
		oper := *(*uint32)(unsafe.Add(p, 104))
		var mac net.HardwareAddr
		if physLen >= 6 {
			mac = net.HardwareAddr(append([]byte(nil), unsafe.Slice((*byte)(unsafe.Add(p, 80)), 6)...))
		}
		name := cstr(adapterName)
		desc := syscall.UTF16ToString((*[256]uint16)(unsafe.Pointer(friendly))[:])
		if ifType == ifTypeEthernet || ifType == ifTypeIEEE80211 {
			pn := "\\Device\\NPF_" + name
			out = append(out, winAdapter{pcapName: pn, mac: mac, a: adapter{
				Name: pn, Desc: desc, WiFi: ifType == ifTypeIEEE80211, Up: oper == ifOperStatusUp, Hardware: mac.String(),
			}})
		}
		if next == nil {
			break
		}
		p = unsafe.Pointer(next)
	}
	return out
}

func listAdapters() []adapter {
	var out []adapter
	for _, w := range windowsInterfaces() {
		out = append(out, w.a)
	}
	return out
}

//go:build windows

package main

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// Windows system tray using shell32/user32 directly (no CGO).

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	pRegisterClassEx  = user32.NewProc("RegisterClassExW")
	pCreateWindowEx   = user32.NewProc("CreateWindowExW")
	pDefWindowProc    = user32.NewProc("DefWindowProcW")
	pGetMessage       = user32.NewProc("GetMessageW")
	pTranslateMessage = user32.NewProc("TranslateMessage")
	pDispatchMessage  = user32.NewProc("DispatchMessageW")
	pPostQuitMessage  = user32.NewProc("PostQuitMessage")
	pCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	pAppendMenu       = user32.NewProc("AppendMenuW")
	pDestroyMenu      = user32.NewProc("DestroyMenu")
	pTrackPopupMenu   = user32.NewProc("TrackPopupMenu")
	pSetForegroundWnd = user32.NewProc("SetForegroundWindow")
	pGetCursorPos     = user32.NewProc("GetCursorPos")
	pLoadIcon         = user32.NewProc("LoadIconW")
	pLoadImage        = user32.NewProc("LoadImageW")
	pPostMessage      = user32.NewProc("PostMessageW")
	pOpenClipboard    = user32.NewProc("OpenClipboard")
	pCloseClipboard   = user32.NewProc("CloseClipboard")
	pEmptyClipboard   = user32.NewProc("EmptyClipboard")
	pSetClipboardData = user32.NewProc("SetClipboardData")
	pMessageBox       = user32.NewProc("MessageBoxW")
	pShellNotifyIcon  = shell32.NewProc("Shell_NotifyIconW")
	pGetModuleHandle  = kernel32.NewProc("GetModuleHandleW")
	pGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	pGlobalLock       = kernel32.NewProc("GlobalLock")
	pGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
)

const (
	wmDestroy      = 0x0002
	wmCommand      = 0x0111
	wmRButtonUp    = 0x0205
	wmLButtonUp    = 0x0202
	wmApp          = 0x8000
	wmTray         = wmApp + 1
	nimAdd         = 0
	nimModify      = 1
	nimDelete      = 2
	nifMessage     = 1
	nifIcon        = 2
	nifTip         = 4
	mfString       = 0x0000
	mfSeparator    = 0x0800
	mfChecked      = 0x0008
	mfGrayed       = 0x0001
	mfPopup        = 0x0010
	tpmRightButton = 0x0002
	idiApplication = 32512
	imageIcon      = 1
	lrDefaultSize  = 0x0040
	lrShared       = 0x8000

	cmdCopyCode = 1001
	cmdNewCode  = 1002
	cmdNAT      = 1003
	cmdQuit     = 1004
	cmdAdapter0 = 2000
)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type point struct{ x, y int32 }

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

var (
	trayApp  *app
	trayHwnd uintptr
	trayNID  notifyIconData
)

func utf16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func loadAppIcon(hInst uintptr, cx, cy int) uintptr {
	// Resource ID 1 is embedded from rsrc_windows_amd64.syso (Open Source Box Open Corner logo).
	flags := uintptr(lrShared)
	if cx == 0 && cy == 0 {
		flags |= lrDefaultSize
	}
	h, _, _ := pLoadImage.Call(hInst, 1, imageIcon, uintptr(cx), uintptr(cy), flags)
	if h != 0 {
		return h
	}
	h, _, _ = pLoadIcon.Call(0, idiApplication)
	return h
}

func trayTip(a *app) string {
	a.mu.Lock()
	st := a.statusTxt
	var extra string
	for _, br := range a.runs {
		if br.nat != nil {
			fwds := br.nat.Forwards()
			if len(fwds) > 0 {
				extra = fmt.Sprintf(" · %s", fwds[0].URL)
			} else {
				extra = " · 10.77.0.2"
			}
			break
		}
		if br.info.IP != "" {
			extra = " · " + br.info.IP
			break
		}
	}
	a.mu.Unlock()
	tip := "OSB Bridge · " + st + extra
	if len(tip) > 120 {
		tip = tip[:120]
	}
	return tip
}

func updateTip() {
	if trayHwnd == 0 {
		return
	}
	tip, _ := syscall.UTF16FromString(trayTip(trayApp))
	for i := range trayNID.szTip {
		trayNID.szTip[i] = 0
	}
	copy(trayNID.szTip[:], tip)
	pShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&trayNID)))
}

func copyToClipboard(s string) {
	u, _ := syscall.UTF16FromString(s)
	h, _, _ := pGlobalAlloc.Call(0x0002, uintptr(len(u)*2))
	if h == 0 {
		return
	}
	p, _, _ := pGlobalLock.Call(h)
	dst := unsafe.Slice((*uint16)(*(*unsafe.Pointer)(unsafe.Pointer(&p))), len(u))
	copy(dst, u)
	pGlobalUnlock.Call(h)
	pOpenClipboard.Call(trayHwnd)
	pEmptyClipboard.Call()
	pSetClipboardData.Call(13, h) // CF_UNICODETEXT; clipboard owns h
	pCloseClipboard.Call()
}

func addMenuItem(menu uintptr, flags uintptr, id uintptr, text string) {
	pAppendMenu.Call(menu, flags, id, uintptr(unsafe.Pointer(utf16(text))))
}

func showMenu() {
	menu, _, _ := pCreatePopupMenu.Call()
	a := trayApp
	a.mu.Lock()
	code, status, sel, forceNAT := a.code, a.statusTxt, a.adapter, a.forceNAT
	var lines []string
	var activeReason string
	for _, br := range a.runs {
		ip := br.info.IP
		if br.nat != nil {
			if lip := br.nat.LeaseIP(); lip != "" {
				ip = lip
			} else {
				ip = "10.77.0.2"
			}
		}
		if ip == "" {
			ip = "waiting for DHCP"
		}
		lines = append(lines, "MCU "+br.info.MAC+" · "+ip)
		if br.info.FallbackReason != "" {
			activeReason = br.info.FallbackReason
		}
		if br.nat != nil {
			for _, f := range br.nat.Forwards() {
				lines = append(lines, fmt.Sprintf("  Forward :%d -> %s", f.GuestPort, f.URL))
			}
		}
	}
	a.mu.Unlock()
	if activeReason == "" {
		_, link := pickAdapter(sel)
		npcapOK, _ := npcapAvailable()
		activeReason = computeFallbackReason(forceNAT, "", link, npcapOK)
	}
	addMenuItem(menu, mfString|mfGrayed, 0, "OSB Bridge · "+status)
	if activeReason != "" {
		addMenuItem(menu, mfString|mfGrayed, 0, "Mode note: "+activeReason)
	}
	for _, l := range lines {
		addMenuItem(menu, mfString|mfGrayed, 0, l)
	}
	addMenuItem(menu, mfSeparator, 0, "")
	addMenuItem(menu, mfString, cmdCopyCode, "Copy pairing code ("+code+")")
	addMenuItem(menu, mfString, cmdNewCode, "New pairing code")
	sub, _, _ := pCreatePopupMenu.Call()
	addMenuItem(sub, mfString|boolFlag(sel == "", mfChecked), cmdAdapter0, "Auto")
	for i, ad := range listAdapters() {
		kind := "Ethernet"
		if ad.WiFi {
			kind = "Wi-Fi"
		}
		addMenuItem(sub, mfString|boolFlag(sel == ad.Name, mfChecked), uintptr(cmdAdapter0+1+i), ad.Desc+" ("+kind+")")
	}
	pAppendMenu.Call(menu, mfPopup, sub, uintptr(unsafe.Pointer(utf16("Adapter"))))
	addMenuItem(menu, mfString|boolFlag(forceNAT, mfChecked), cmdNAT, "Force NAT fallback")
	addMenuItem(menu, mfSeparator, 0, "")
	addMenuItem(menu, mfString, cmdQuit, "Quit")
	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWnd.Call(trayHwnd)
	pTrackPopupMenu.Call(menu, tpmRightButton, uintptr(pt.x), uintptr(pt.y), 0, trayHwnd, 0)
	pDestroyMenu.Call(menu)
}

func boolFlag(b bool, f uintptr) uintptr {
	if b {
		return f
	}
	return 0
}

func onCommand(id uintptr) {
	a := trayApp
	switch {
	case id == cmdCopyCode:
		a.mu.Lock()
		code := a.code
		a.mu.Unlock()
		copyToClipboard(code)
	case id == cmdNewCode:
		a.mu.Lock()
		a.code = newCode()
		code := a.code
		a.mu.Unlock()
		a.logf("new pairing code: %s", code)
	case id == cmdNAT:
		a.mu.Lock()
		a.forceNAT = !a.forceNAT
		a.mu.Unlock()
	case id == cmdQuit:
		pShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&trayNID)))
		a.detach("")
		pPostQuitMessage.Call(0)
	case id >= cmdAdapter0:
		ads := listAdapters()
		a.mu.Lock()
		if id == cmdAdapter0 {
			a.adapter = ""
		} else if i := int(id - cmdAdapter0 - 1); i >= 0 && i < len(ads) {
			a.adapter = ads[i].Name
		}
		a.mu.Unlock()
	}
}

func wndProc(hwnd uintptr, m uint32, wp, lp uintptr) uintptr {
	switch m {
	case wmTray:
		switch lp & 0xffff {
		case wmRButtonUp, wmLButtonUp:
			showMenu()
		}
		return 0
	case wmCommand:
		onCommand(wp & 0xffff)
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, uintptr(m), wp, lp)
	return r
}

func runUI(a *app, tray bool) {
	if !tray {
		select {}
	}
	runtime.LockOSThread()
	trayApp = a
	hInst, _, _ := pGetModuleHandle.Call(0)
	iconLarge := loadAppIcon(hInst, 32, 32)
	iconSmall := loadAppIcon(hInst, 16, 16)
	cls := utf16("OsbBridgeTray")
	wc := wndClassEx{
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hIcon:         iconLarge,
		hIconSm:       iconSmall,
		lpszClassName: cls,
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
	const hwndMessage = ^uintptr(2) // HWND_MESSAGE = -3
	trayHwnd, _, _ = pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(utf16("osb-bridge"))), 0, 0, 0, 0, 0, hwndMessage, 0, hInst, 0)
	trayNID = notifyIconData{hWnd: trayHwnd, uID: 1, uFlags: nifMessage | nifIcon | nifTip, uCallbackMessage: wmTray, hIcon: iconSmall}
	trayNID.cbSize = uint32(unsafe.Sizeof(trayNID))
	updateTip()
	pShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&trayNID)))
	a.onChange = func() { updateTip() }
	updateTip()
	var m msg
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

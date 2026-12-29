//go:build windows

package main

// Behaviour that differs when osb-bridge runs as an MSIX package (Microsoft Store).
//
//   - The tray build has no console, so a failed start (for example port 47621 is
//     already taken because osb-bridge is already running) would be invisible.
//     showStartupError shows a message box instead.
//   - When packaged, log output is also written to
//     %LOCALAPPDATA%\OSB Bridge\osb-bridge.log (inside the package's per-user
//     storage), because a tray app has nowhere to show stdout. The log stays on
//     the computer and is removed when the app is uninstalled.
//
// osb-bridge never updates itself; the Microsoft Store updates the package.

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	storeKernel32               = syscall.NewLazyDLL("kernel32.dll")
	pGetCurrentPackageFullName  = storeKernel32.NewProc("GetCurrentPackageFullName")
	pGetConsoleWindow           = storeKernel32.NewProc("GetConsoleWindow")
	storeUser32                 = syscall.NewLazyDLL("user32.dll")
	pStoreMessageBox            = storeUser32.NewProc("MessageBoxW")
	packagedKnown, packagedFlag bool
)

const appModelErrorNoPackage = 15700

// isPackaged reports whether this process runs with MSIX package identity.
func isPackaged() bool {
	if packagedKnown {
		return packagedFlag
	}
	packagedKnown = true
	if err := pGetCurrentPackageFullName.Find(); err != nil {
		return false // Windows versions before 8
	}
	r, _, _ := pGetCurrentPackageFullName.Call(0, 0)
	packagedFlag = uint32(r) != appModelErrorNoPackage
	return packagedFlag
}

func hasConsole() bool {
	h, _, _ := pGetConsoleWindow.Call()
	return h != 0
}

// setupStoreLogging mirrors the log to a file under LocalAppData when packaged.
func setupStoreLogging() {
	if !isPackaged() {
		return
	}
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return
	}
	dir := filepath.Join(base, "OSB Bridge")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	path := filepath.Join(dir, "osb-bridge.log")
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if st, err := os.Stat(path); err == nil && st.Size() > 1<<20 {
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return
	}
	log.SetOutput(f)
}

// showStartupError reports a fatal startup problem. Console builds print to
// stderr as before; the tray build shows a message box.
func showStartupError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	if hasConsole() {
		return
	}
	text, _ := syscall.UTF16PtrFromString(msg)
	title, _ := syscall.UTF16PtrFromString("OSB Bridge")
	const mbOKIconError = 0x00000000 | 0x00000010 | 0x00010000 // MB_OK | MB_ICONERROR | MB_SETFOREGROUND
	pStoreMessageBox.Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), mbOKIconError)
}

//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func runUI(a *app, tray bool) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	a.detach("")
}

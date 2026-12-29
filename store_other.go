//go:build !windows

package main

import (
	"fmt"
	"os"
)

func isPackaged() bool { return false }

func setupStoreLogging() {}

func showStartupError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
}

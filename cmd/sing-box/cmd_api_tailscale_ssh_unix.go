//go:build !with_zxsec_slim && (!windows)

package main

import (
	"os"
	"syscall"
)

func executeSSH(path string, argv []string) error {
	return syscall.Exec(path, argv, os.Environ())
}

//go:build !windows

package utils

import (
	"os"
	"syscall"
)

func daemonSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

func signalServiceStop(process *os.Process) error { return process.Signal(syscall.SIGTERM) }

//go:build windows

package utils

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func daemonSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
}

// Windows does not support sending SIGTERM to an arbitrary child process.
func signalServiceStop(process *os.Process) error { return process.Kill() }

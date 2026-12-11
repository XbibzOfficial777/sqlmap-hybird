//go:build unix

package session

import (
	"os"
	"syscall"
)

func lockFD(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}

func unlockFD(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

//go:build !unix

package session

import "os"

// lockFD is a no-op where flock is unavailable; the atomic rename in Flush
// still guarantees the file is never observed half-written.
func lockFD(f *os.File) error { return nil }

func unlockFD(f *os.File) {}

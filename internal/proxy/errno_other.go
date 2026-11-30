//go:build !windows

package proxy

import "syscall"

// platformErrnoName has no extra work to do outside Windows: socket errors
// already report the POSIX numbers handled by normalizeErrno.
func platformErrnoName(_ syscall.Errno) (string, bool) {
	return "", false
}

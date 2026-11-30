//go:build windows

package proxy

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func TestNormalizeErrno_WindowsWinsockCodes(t *testing.T) {
	cases := []struct {
		code int
		want string
	}{
		{10054, "ECONNRESET"},
		{10053, "ECONNABORTED"},
		{10061, "ECONNREFUSED"},
		{10060, "ETIMEDOUT"},
		{10065, "EHOSTUNREACH"},
		{10051, "ENETUNREACH"},
	}
	for _, tc := range cases {
		if got := normalizeErrno(syscall.Errno(tc.code)); got != tc.want {
			t.Fatalf("normalizeErrno(%d) = %q, want %q", tc.code, got, tc.want)
		}
	}
}

// A Winsock reset arrives wrapped the way the net package wraps socket errors:
// *net.OpError -> *os.SyscallError -> syscall.Errno(raw Winsock code).
func TestIsClientReadResetError_WindowsSocketReset(t *testing.T) {
	err := &net.OpError{
		Op:  "read",
		Net: "tcp",
		Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.Errno(10054)},
	}
	if !isClientReadResetError(err) {
		t.Fatal("a Winsock 10054 reset must be classified as a client read reset")
	}
	if got := extractErrnoCode(err); got != "ECONNRESET" {
		t.Fatalf("extractErrnoCode = %q, want ECONNRESET", got)
	}
}

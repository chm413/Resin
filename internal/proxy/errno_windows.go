//go:build windows

package proxy

import "syscall"

// Raw Winsock error codes.
//
// Windows socket calls report these numbers, while Go's syscall.ECONNRESET-style
// constants carry the APPLICATION_ERROR bit (syscall.ECONNRESET is 536870935,
// not 10054), so comparing an errno against the constants never matches a real
// socket error. Without this mapping a client-side TCP reset looked like an
// upstream failure and could open the circuit breaker on a healthy node.
const (
	wsaENETUNREACH  = 10051
	wsaECONNABORTED = 10053
	wsaECONNRESET   = 10054
	wsaETIMEDOUT    = 10060
	wsaECONNREFUSED = 10061
	wsaEHOSTUNREACH = 10065
)

// platformErrnoName maps Windows socket errors onto the POSIX-style names used
// in request logs and in benign-error classification.
func platformErrnoName(errno syscall.Errno) (string, bool) {
	switch int(errno) {
	case wsaECONNRESET:
		return "ECONNRESET", true
	case wsaECONNABORTED:
		return "ECONNABORTED", true
	case wsaECONNREFUSED:
		return "ECONNREFUSED", true
	case wsaENETUNREACH:
		return "ENETUNREACH", true
	case wsaEHOSTUNREACH:
		return "EHOSTUNREACH", true
	case wsaETIMEDOUT:
		return "ETIMEDOUT", true
	}

	// Keep Go's own constants working as well, for errors constructed with them.
	switch errno {
	case syscall.ECONNRESET:
		return "ECONNRESET", true
	case syscall.ECONNABORTED:
		return "ECONNABORTED", true
	case syscall.ECONNREFUSED:
		return "ECONNREFUSED", true
	case syscall.ENETUNREACH:
		return "ENETUNREACH", true
	case syscall.EHOSTUNREACH:
		return "EHOSTUNREACH", true
	case syscall.ETIMEDOUT:
		return "ETIMEDOUT", true
	}
	return "", false
}

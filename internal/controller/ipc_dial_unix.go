//go:build !windows

package controller

import (
	"net"
	"time"
)

func dialIPC(address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", address, timeout)
}

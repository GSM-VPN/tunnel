//go:build !windows

package controller

import (
	"net"
	"os"
	"time"
)

func dialIPC(address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", address, timeout)
}

// probeIPC reports whether the Core socket exists.
func probeIPC(address string) error {
	_, err := os.Stat(address)
	return err
}

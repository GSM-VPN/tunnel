//go:build windows

package controller

import (
	"net"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

func dialIPC(address string, timeout time.Duration) (net.Conn, error) {
	if !strings.HasPrefix(address, `\\.\pipe\`) {
		address = `\\.\pipe\` + strings.TrimLeft(address, `\`)
	}
	return winio.DialPipe(address, &timeout)
}

// probeIPC reports whether the Core pipe accepts connections. A named pipe
// cannot be inspected with os.Stat.
func probeIPC(address string) error {
	connection, err := dialIPC(address, 100*time.Millisecond)
	if err != nil {
		return err
	}
	return connection.Close()
}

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

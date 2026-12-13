//go:build linux

package main

import (
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func socketOptions(reuse, fast bool) func(string, string, syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			if reuse {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			}
			if sockErr == nil && fast && strings.HasPrefix(network, "tcp") {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN, 128)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

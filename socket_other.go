//go:build !linux

package main

import "syscall"

func socketOptions(bool, bool) func(string, string, syscall.RawConn) error { return nil }

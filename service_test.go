package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReloadRollbackAndDrain(t *testing.T) {
	s := newService(t.Context())
	t.Cleanup(s.close)
	a, b := newListener(t), newListener(t)
	lns := map[string]net.Listener{"a": a, "b": b}
	listen := func(_, addr string) (net.Listener, error) {
		if ln := lns[addr]; ln != nil {
			return ln, nil
		}
		return nil, errors.New("address unavailable")
	}

	initial := []listenerConfig{
		{
			Listen:         "a",
			MaxConnections: 1,
		},
	}
	err := s.apply(initial, listen)
	require.NoError(t, err)

	client, err := a.connect(t.Context())
	require.NoError(t, err)
	defer client.Close()

	// The first byte is consumed by a worker using the original config.
	_, err = client.Write([]byte{22})
	require.NoError(t, err)

	invalid := []listenerConfig{
		{
			Listen:         "a",
			MaxConnections: 2,
		},
		{Listen: "b"},
		{Listen: "c"},
	}
	err = s.apply(invalid, listen)
	require.Error(t, err)
	stagedErr := b.ctx.Err()
	require.Error(t, stagedErr, "staged socket left open")

	second, err := a.connect(t.Context())
	require.NoError(t, err)
	defer second.Close()
	_, err = second.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	replacement := newListener(t)
	lns["b"] = replacement
	updated := []listenerConfig{
		{Listen: "b"},
	}
	err = s.apply(updated, listen)
	require.NoError(t, err)
	removedErr := a.ctx.Err()
	require.Error(t, removedErr, "removed listener still open")

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	next, err := replacement.connect(ctx)
	require.NoError(t, err)
	defer next.Close()
	_, err = next.Write([]byte{22})
	require.NoError(t, err)

	// Removing a listener lets its accepted connections finish the handshake.
	_, err = client.Write([]byte{3})
	require.NoError(t, err)
}

func TestConnectionLimitAcrossReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := newListener(t)
		s := newService(t.Context())
		t.Cleanup(s.close)
		cfg := listenerConfig{
			Listen:         "a",
			MaxConnections: 2,
		}
		listen := func(_, _ string) (net.Listener, error) {
			return ln, nil
		}
		err := s.apply([]listenerConfig{cfg}, listen)
		require.NoError(t, err)

		open := func() net.Conn {
			t.Helper()
			c, err := ln.connect(t.Context())
			require.NoError(t, err)
			t.Cleanup(func() {
				c.Close()
			})
			return c
		}
		first := open()
		_, err = first.Write([]byte{22})
		require.NoError(t, err)

		cfg.MaxConnections = 1
		err = s.apply([]listenerConfig{cfg}, listen)
		require.NoError(t, err)

		excess := open()
		_, err = excess.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
		first.Close()
		synctest.Wait()
		replacement := open()
		_, err = replacement.Write([]byte{22})
		require.NoError(t, err)
	})
}

func TestRetryableAcceptError(t *testing.T) {
	retryable := []error{
		syscall.EMFILE,
		syscall.ENFILE,
		syscall.ECONNABORTED,
		syscall.ECONNRESET,
		syscall.EAGAIN,
		syscall.EINTR,
		os.ErrDeadlineExceeded,
	}
	for _, err := range retryable {
		acceptErr := &net.OpError{
			Op:  "accept",
			Err: err,
		}
		retry := retryableAcceptError(acceptErr)
		require.True(t, retry, "should retry %v", err)
	}
	for _, err := range []error{net.ErrClosed, syscall.EINVAL} {
		retry := retryableAcceptError(err)
		require.False(t, retry, "unexpected retry for %v", err)
	}
}

func TestGlobalConnectionLimit(t *testing.T) {
	cfg := []listenerConfig{
		{
			Listen:      ":80",
			globalLimit: 1,
		},
		{
			Listen:      ":443",
			globalLimit: 1,
		},
	}
	sockets := map[string]*pipeListener{
		":80":  newListener(t),
		":443": newListener(t),
	}
	listen := func(_, addr string) (net.Listener, error) {
		return sockets[addr], nil
	}

	svc := newService(t.Context())
	defer svc.close()
	err := svc.apply(cfg, listen)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	first, err := sockets[":80"].connect(ctx)
	require.NoError(t, err)
	defer first.Close()
	_, err = first.Write([]byte{22})
	require.NoError(t, err)
	second, err := sockets[":443"].connect(ctx)
	require.NoError(t, err)
	defer second.Close()
	_, err = second.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

func TestUnixSocketPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.sock")
	cfg := validatedListener(t, listenerConfig{
		Listen:       "unix:" + path,
		AllowedHosts: []string{"*"},
	})
	svc := newService(t.Context())
	t.Cleanup(svc.close)

	listen := func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if !errors.Is(err, syscall.EPERM) {
			return ln, err
		}
		// Sandboxes may deny bind. Exercise chmod on a temporary inode.
		t.Logf("using a file for socket permissions: %v", err)
		err = os.WriteFile(address, nil, 0o400)
		return newListener(t), err
	}
	err := svc.apply([]listenerConfig{cfg}, listen)
	require.NoError(t, err)

	mode := "0600"
	cfg.UnixMode = &mode
	cfg = validatedListener(t, cfg)
	err = svc.apply([]listenerConfig{cfg}, listen)
	require.Error(t, err)

	info, err := os.Stat(path)
	require.NoError(t, err)
	permissions := info.Mode().Perm()
	require.Equal(t, os.FileMode(0o660), permissions)

	privatePath := filepath.Join(t.TempDir(), "private.sock")
	cfg.Listen = "unix:" + privatePath
	err = svc.apply([]listenerConfig{cfg}, listen)
	require.NoError(t, err)
	info, err = os.Stat(privatePath)
	require.NoError(t, err)
	permissions = info.Mode().Perm()
	require.Equal(t, os.FileMode(0o600), permissions)
}

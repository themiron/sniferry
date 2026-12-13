package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"time"
)

const initialTimeout = 10 * time.Second

type dialFunc func(context.Context, string, string) (net.Conn, error)

func forwardStream(ctx context.Context, client net.Conn, cfg listenerConfig) error {
	defer client.Close()
	raw := client
	stopClient := context.AfterFunc(ctx, func() {
		raw.Close()
	})
	defer stopClient()

	timeout := cfg.HelloTimeout
	if timeout == 0 {
		timeout = initialTimeout
	}
	if err := client.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	peer, err := acceptProxy(client, cfg)
	if err != nil {
		return err
	}
	client = peer
	// PROXY replaces LocalAddr with the original TCP destination.
	if dst, ok := peer.LocalAddr().(*net.TCPAddr); ok && cfg.originalPort == "" {
		if dst.Port < 1 || dst.Port > 65535 {
			return errors.New("invalid destination port")
		}
		if cfg.byPort != nil {
			policy, ok := cfg.byPort[dst.Port]
			if !ok {
				policy, ok = cfg.byPort[0]
			}
			if !ok {
				return errors.New("no protocol allowed on original destination port")
			}
			policy.admission, policy.guard, policy.dial = cfg.admission, cfg.guard, cfg.dial
			cfg = policy
		}
		cfg.originalPort = strconv.Itoa(dst.Port)
	}
	if cfg.admission != nil {
		release, ok := cfg.admission.admit(addressIP(peer.RemoteAddr()), cfg, time.Now())
		if !ok {
			return errors.New("client admission denied")
		}
		if release != nil {
			defer release()
		}
	}
	if cfg.protocol == "http" || cfg.protocol == "http2" {
		return serveHTTPConn(ctx, client, cfg)
	}
	var hello io.Reader = client
	if cfg.plainHTTP != "" {
		var first [1]byte
		if _, err := io.ReadFull(client, first[:]); err != nil {
			return err
		}
		hello = io.MultiReader(bytes.NewReader(first[:]), client)
		if first[0] != 22 { // A TLS ClientHello starts with a handshake record.
			cfg.protocol = cfg.plainHTTP
			return serveHTTPConn(ctx, &proxyConn{
				Conn:        client,
				reader:      hello,
				source:      client.RemoteAddr(),
				destination: client.LocalAddr(),
			}, cfg)
		}
	}
	if cfg.originalPort == "" { // Direct Unix stream.
		cfg.originalPort = "443"
	}
	host, prefix, err := readHello(hello, cfg.MaxHelloBytes)
	if err != nil {
		return err
	}
	dest, err := cfg.target(host)
	if err != nil {
		return err
	}
	upstream, err := cfg.dialOrigin(ctx, "tcp", dest, client.RemoteAddr(), client.LocalAddr())
	if err != nil {
		return err
	}
	defer upstream.Close()
	if cfg.AccessLog {
		log.Printf("tls peer=%s name=%s backend=%s upstream=%s",
			client.RemoteAddr(), host, dest.address, upstream.RemoteAddr(),
		)
	}
	stopUpstream := context.AfterFunc(ctx, func() {
		upstream.Close()
	})
	defer stopUpstream()
	if err := upstream.SetWriteDeadline(time.Now().Add(initialTimeout)); err != nil {
		return err
	}
	if _, err := upstream.Write(prefix); err != nil {
		return err
	}
	if err := upstream.SetWriteDeadline(time.Time{}); err != nil {
		return err
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		return err
	}

	relay(client, upstream, cfg.IdleTimeout)
	return nil
}

func copyStream(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if err == nil && closeWrite(dst) == nil {
		return
	}
	dst.Close()
	src.Close()
}

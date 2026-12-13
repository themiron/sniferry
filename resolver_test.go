package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

func TestVerifiedDNSOverTLS(t *testing.T) {
	cert, _ := testCertificate(t, "xn--bcher-kva.test")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Certificate[0],
	})
	err := os.WriteFile(ca, caPEM, 0600)
	require.NoError(t, err)

	r := resolverConfig{
		Address:    "192.0.2.2:853",
		ServerName: "bücher.test",
		CAFile:     ca,
	}
	names := make(chan string, 8)
	res, err := r.buildWithDial(func(_ context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != r.Address {
			t.Errorf("unexpected resolver dial %s %s", network, addr)
		}
		c, up := net.Pipe()
		go func() {
			defer up.Close()
			server := tls.Server(up, &tls.Config{
				Certificates: []tls.Certificate{cert},
			})
			answerDNS(server)
			names <- server.ConnectionState().ServerName
		}()
		return c, nil
	})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ips, err := res.LookupNetIP(ctx, "ip4", "origin.example.")
	require.NoError(t, err)
	require.Len(t, ips, 1)
	resolved := ips[0].Unmap().String()
	require.Equal(t, "192.0.2.88", resolved)
	serverName := <-names
	require.Equal(t, "xn--bcher-kva.test", serverName)
}

func TestResolverPolicy(t *testing.T) {
	a := dnsEndpoint{
		Address:    "192.0.2.1:853",
		ServerName: "dns.test",
	}
	b := dnsEndpoint{
		Address:    "192.0.2.2:53",
		ServerName: "",
	}
	_, err := (resolverConfig{
		Servers: []dnsEndpoint{a, b},
	}).build()
	require.Error(t, err, "mixed resolver transports")
	_, err = (resolverConfig{
		Servers: []dnsEndpoint{a},
	}).build()
	require.NoError(t, err)
}

// Serve a single length-prefixed A or AAAA query over a stream.
func answerDNS(server net.Conn) {
	var size uint16
	if err := binary.Read(server, binary.BigEndian, &size); err != nil {
		return
	}
	wire := make([]byte, size)
	if _, err := io.ReadFull(server, wire); err != nil {
		return
	}

	var msg dnsmessage.Message
	if err := msg.Unpack(wire); err != nil || len(msg.Questions) != 1 {
		return
	}
	q := msg.Questions[0]
	answer := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  q.Name,
			Class: q.Class,
			TTL:   10,
		},
	}
	switch q.Type {
	case dnsmessage.TypeA:
		ip := netip.MustParseAddr("192.0.2.88")
		answer.Body = &dnsmessage.AResource{A: ip.As4()}
	case dnsmessage.TypeAAAA:
		ip := netip.MustParseAddr("2001:db8::88")
		answer.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
	default:
		return
	}
	msg.Response = true
	msg.RecursionAvailable = true
	msg.Answers = []dnsmessage.Resource{answer}
	msg.Additionals = nil
	reply, err := msg.AppendPack(make([]byte, 2))
	if err != nil {
		return
	}
	binary.BigEndian.PutUint16(reply, uint16(len(reply)-2))
	_, _ = server.Write(reply)
}

func testDNSDial(context.Context, string, string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		answerDNS(server)
	}()
	return client, nil
}

func TestCachedLookupBypassesQueryLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cfg := validatedListener(t, listenerConfig{
		Listen:       ":443",
		AllowedHosts: []string{"*"},
		Resolver: &resolverConfig{
			CacheTTL:   time.Minute,
			MaxQueries: 1,
		},
	})
	cfg.dns = &net.Resolver{
		PreferGo: true,
		Dial:     testDNSDial,
	}
	peer := netip.MustParseAddr("192.0.2.1")
	lookup := func(host string) ([]netip.Addr, error) {
		return cfg.lookup(ctx, host, peer)
	}
	first, err := lookup("cached.test")
	require.NoError(t, err)
	require.NotEmpty(t, first)

	// Hold an uncached query open while testing the other two names.
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	cfg.dns = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
				return testDNSDial(ctx, network, addr)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	done := make(chan error, 1)
	go func() {
		_, err := lookup("pending.test")
		done <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	got, err := lookup("cached.test")
	require.NoError(t, err)
	require.Equal(t, first, got)
	_, err = lookup("other.test")
	require.Error(t, err)
	ctxErr := ctx.Err()
	require.NoError(t, ctxErr)
	close(release)
	pendingErr := <-done
	require.NoError(t, pendingErr)
}

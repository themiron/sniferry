package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFragmentedClientHello(t *testing.T) {
	client, capture := net.Pipe()
	defer capture.Close()
	defer client.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{
			ServerName: "api.example.test",
		}).Handshake()
	}()
	host, wire, err := readHello(capture, 0)
	require.NoError(t, err)
	require.Equal(t, "api.example.test", host)

	var payload, split []byte
	for len(wire) > 0 {
		n := int(binary.BigEndian.Uint16(wire[3:5]))
		payload = append(payload, wire[5:5+n]...)
		wire = wire[5+n:]
	}
	for len(payload) > 0 {
		n := min(3, len(payload))
		split = append(split, 22, 3, 1, 0, byte(n))
		split = append(split, payload[:n]...)
		payload = payload[n:]
	}
	got, prefix, err := readHello(bytes.NewReader(split), 0)
	require.NoError(t, err)
	require.Equal(t, host, got)
	require.Equal(t, split, prefix)
	invalidHellos := [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n"),
		split[:len(split)-1],
		{22, 3, 1, 255, 255},
		{22, 3, 1, 0, 4, 1, 255, 255, 255},
	}
	for _, malformed := range invalidHellos {
		_, _, err := readHello(bytes.NewReader(malformed), 0)
		require.Error(t, err)
	}
}

func testHelloBody(host string) []byte {
	p := make([]byte, 35)
	p[0], p[1] = 3, 3
	p = append(p, 0, 2, 0x13, 1, 1, 0)
	name := append([]byte{0, 0, byte(len(host))}, host...)
	data := append([]byte{0, byte(len(name))}, name...)
	ext := append([]byte{0, 0, 0, byte(len(data))}, data...)
	return append(append(p, 0, byte(len(ext))), ext...)
}

func FuzzHello(f *testing.F) {
	f.Add(testHelloBody("origin.test"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = helloName(b)
		_, _, _ = readHello(bytes.NewReader(b), 0)
	})
}

package main

import (
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/cryptobyte"
)

var errHello = errors.New("invalid TLS ClientHello")
var errSNI = errors.New("invalid TLS server name")
var errNoName = errors.New("missing TLS server name")

// readHello retains the original records, including any bytes following
// the hello in its last record. Only the handshake payload is reassembled.
func readHello(r io.Reader, maxPrefix int) (string, []byte, error) {
	if maxPrefix == 0 {
		maxPrefix = 256 << 10
	}
	var wire, handshake []byte
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return "", nil, err
		}
		size := int(binary.BigEndian.Uint16(hdr[3:]))
		if hdr[0] != 22 || hdr[1] != 3 || size == 0 || size > 1<<14 || len(wire)+5+size > maxPrefix {
			return "", nil, errHello
		}
		wire = append(wire, hdr[:]...)
		start := len(wire)
		wire = append(wire, make([]byte, size)...)
		if _, err := io.ReadFull(r, wire[start:]); err != nil {
			return "", nil, err
		}
		handshake = append(handshake, wire[start:]...)
		if handshake[0] != 1 {
			return "", nil, errHello
		}
		if len(handshake) < 4 {
			continue
		}
		length := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if length > maxPrefix-9 {
			return "", nil, errHello
		}
		if len(handshake)-4 >= length {
			host, err := helloName(handshake[4 : 4+length])
			return host, wire, err
		}
	}
}

func helloName(hello cryptobyte.String) (string, error) {
	var sessionID, suites, compression, extensions cryptobyte.String
	// Skip legacy_version and random. The endpoints negotiate the TLS version.
	if !hello.Skip(34) || !hello.ReadUint8LengthPrefixed(&sessionID) || len(sessionID) > 32 ||
		!hello.ReadUint16LengthPrefixed(&suites) || len(suites) < 2 || len(suites)%2 != 0 ||
		!hello.ReadUint8LengthPrefixed(&compression) || compression.Empty() ||
		(!hello.Empty() && !hello.ReadUint16LengthPrefixed(&extensions)) || !hello.Empty() {
		return "", errHello
	}
	var host string
	for count := 0; !extensions.Empty(); count++ {
		if count >= 64 {
			return "", errHello
		}
		var kind uint16
		var data cryptobyte.String
		if !extensions.ReadUint16(&kind) || !extensions.ReadUint16LengthPrefixed(&data) {
			return "", errHello
		}
		if kind == 0xff01 && (len(data) != 1 || data[0] != 0) {
			return "", errHello
		}
		if kind != 0 {
			continue
		}
		var names cryptobyte.String
		if host != "" || !data.ReadUint16LengthPrefixed(&names) || !data.Empty() {
			return "", errSNI
		}
		for !names.Empty() {
			var nameType uint8
			var name cryptobyte.String
			if !names.ReadUint8(&nameType) || !names.ReadUint16LengthPrefixed(&name) || name.Empty() {
				return "", errSNI
			}
			if nameType == 0 {
				var ok bool
				if host != "" {
					return "", errSNI
				}
				host, ok = wireHost(string(name))
				if !ok {
					return "", errSNI
				}
			}
		}
		if host == "" {
			return "", errSNI
		}
	}
	if host == "" {
		return "", errNoName
	}
	return host, nil
}

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// A route shares one available proxy connection. Replaced sessions drain
// existing streams and close on the transport's idle timeout.
type h2Session struct {
	client *http2.ClientConn
	local  net.Addr
	remote net.Addr
}

func newH2Session(ctx context.Context, c net.Conn) (*h2Session, error) {
	tr := http2.Transport{
		IdleConnTimeout:    90 * time.Second,
		WriteByteTimeout:   initialTimeout,
		MaxHeaderListSize:  64 << 10,
		DisableCompression: true,
	}
	stop := context.AfterFunc(ctx, func() {
		c.Close()
	})
	client, err := tr.NewClientConn(c)
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return &h2Session{
		client: client,
		local:  c.LocalAddr(),
		remote: c.RemoteAddr(),
	}, nil
}

func (s *h2Session) connect(ctx context.Context, req *http.Request) (net.Conn, error) {
	// The dialing deadline ends when CONNECT succeeds. The request itself
	// must remain alive until the caller closes this stream.
	streamCtx, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, cancel)
	body, writer := io.Pipe()
	req = req.WithContext(streamCtx)
	req.Body = body
	req.ContentLength = -1
	resp, err := s.client.RoundTrip(req)
	if !stop() {
		err = ctx.Err()
	}
	if err == nil && resp.StatusCode/100 != 2 {
		err = fmt.Errorf("HTTP/2 CONNECT failed with status %d", resp.StatusCode)
	}
	if err != nil {
		cancel()
		_ = writer.Close()
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	return &h2Stream{
		session: s,
		reader:  resp.Body,
		writer:  writer,
		cancel:  cancel,
	}, nil
}

// Timeouts abort just this CONNECT stream. A socket deadline would affect
// every other request multiplexed on the same connection.
type h2Stream struct {
	session       *h2Session
	reader        io.ReadCloser
	writer        *io.PipeWriter
	cancel        context.CancelFunc
	mu            sync.Mutex
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time
	timer         *time.Timer
}

func (s *h2Stream) LocalAddr() net.Addr         { return s.session.local }
func (s *h2Stream) RemoteAddr() net.Addr        { return s.session.remote }
func (s *h2Stream) Read(b []byte) (int, error)  { return s.reader.Read(b) }
func (s *h2Stream) Write(b []byte) (int, error) { return s.writer.Write(b) }
func (s *h2Stream) CloseWrite() error           { return s.writer.Close() }

func (s *h2Stream) Close() error {
	return s.close(false)
}

func (s *h2Stream) deadline() time.Time {
	if s.readDeadline.IsZero() || !s.writeDeadline.IsZero() && s.writeDeadline.Before(s.readDeadline) {
		return s.writeDeadline
	}
	return s.readDeadline
}

func (s *h2Stream) close(expired bool) error {
	s.mu.Lock()
	d := s.deadline()
	// A timer callback may have raced a deadline extension.
	if s.closed || expired && (d.IsZero() || time.Now().Before(d)) {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
	}
	s.mu.Unlock()
	s.cancel()
	_ = s.writer.Close()
	return s.reader.Close()
}

func (s *h2Stream) setDeadlines(d time.Time, fields ...*time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	for _, field := range fields {
		*field = d
	}
	next := s.deadline()
	if next.IsZero() {
		if s.timer != nil {
			s.timer.Stop()
		}
	} else if s.timer == nil {
		s.timer = time.AfterFunc(time.Until(next), func() {
			_ = s.close(true)
		})
	} else {
		s.timer.Reset(time.Until(next))
	}
	return nil
}

func (s *h2Stream) SetReadDeadline(d time.Time) error {
	return s.setDeadlines(d, &s.readDeadline)
}

func (s *h2Stream) SetWriteDeadline(d time.Time) error {
	return s.setDeadlines(d, &s.writeDeadline)
}

func (s *h2Stream) SetDeadline(d time.Time) error {
	return s.setDeadlines(d, &s.readDeadline, &s.writeDeadline)
}

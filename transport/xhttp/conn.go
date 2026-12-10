package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Conn is an opaque HTTP stream. Socket unwrapping would bypass H2 framing.
type Conn struct {
	upload   net.Conn
	body     net.Conn
	download net.Conn
	producer net.Conn
	cancel   context.CancelFunc
	response io.ReadCloser
	release  func()
	once     sync.Once
	mu       sync.Mutex
	readErr  error
}

func newConn(cancel context.CancelFunc, release func()) *Conn {
	upload, body := net.Pipe()
	download, producer := net.Pipe()
	return &Conn{upload: upload, body: body, download: download, producer: producer, cancel: cancel, release: release}
}

func (c *Conn) receive() {
	_, err := io.Copy(c.producer, c.response)
	c.mu.Lock()
	c.readErr = err
	c.mu.Unlock()
	_ = c.producer.Close()
	_ = c.response.Close()
	// A failed response terminates this request, never its sibling streams.
	if err != nil {
		c.cancel()
		_ = c.body.Close()
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.download.Read(p)
	if errors.Is(err, io.EOF) {
		c.mu.Lock()
		if c.readErr != nil {
			err = c.readErr
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	n, err := c.upload.Write(p)
	if errors.Is(err, io.ErrClosedPipe) {
		c.mu.Lock()
		if c.readErr != nil {
			err = c.readErr
		}
		c.mu.Unlock()
	}
	return n, err
}
func (c *Conn) CloseWrite() error                  { return c.upload.Close() }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.download.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.upload.SetWriteDeadline(t) }
func (c *Conn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		c.cancel()
		_ = c.upload.Close()
		_ = c.body.Close()
		_ = c.download.Close()
		_ = c.producer.Close()
		if c.response != nil {
			_ = c.response.Close()
		}
		c.release()
	})
	return nil
}

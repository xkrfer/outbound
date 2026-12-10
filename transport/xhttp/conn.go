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
	upload         net.Conn
	body           net.Conn
	download       net.Conn
	producer       net.Conn
	cancel         context.CancelFunc
	response       *responseBody
	uploadResponse *responseBody
	release        func()
	once           sync.Once
	mu             sync.Mutex
	readErr        error
}

func newConn(cancel context.CancelFunc) *Conn {
	upload, body := net.Pipe()
	download, producer := net.Pipe()
	return &Conn{upload: upload, body: body, download: download, producer: producer, cancel: cancel}
}

func (c *Conn) receive(split bool) {
	_, err := io.Copy(c.producer, c.response)
	c.mu.Lock()
	if c.readErr == nil {
		c.readErr = err
	}
	c.mu.Unlock()
	if err != nil || split {
		c.cancel()
		_ = c.body.Close()
	}
	_ = c.producer.Close()
	_ = c.response.Close()
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	if c.readErr == nil {
		c.readErr = err
	}
	c.mu.Unlock()
	c.cancel()
	_ = c.body.Close()
	_ = c.producer.Close()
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
			c.response.abort()
		}
		if c.uploadResponse != nil {
			c.uploadResponse.abort()
		}
		c.release()
	})
	return nil
}

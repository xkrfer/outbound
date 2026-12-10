package xhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
)

// One worker owns the sequence and a single bounded batch. Acknowledgements are
// consumed before reusing the batch; an ambiguous POST is never retried.
func (d *Dialer) sendPackets(ctx context.Context, network, session string, c *Conn) {
	defer c.body.Close()
	buffer := make([]byte, d.config.postBytes.pick())
	var nextPost time.Time
	var sequence uint64
	for {
		n, readErr := c.body.Read(buffer)
		if n == 0 {
			if readErr != nil {
				return
			}
			continue
		}
		// Coalesce writes while waiting for the minimum inter-POST interval.
		if time.Now().Before(nextPost) && readErr == nil {
			_ = c.body.SetReadDeadline(nextPost)
			for n < len(buffer) {
				var m int
				m, readErr = c.body.Read(buffer[n:])
				n += m
				if readErr != nil {
					break
				}
			}
			_ = c.body.SetReadDeadline(time.Time{})
			if errors.Is(readErr, os.ErrDeadlineExceeded) {
				readErr = nil
			}
		}
		if delay := time.Until(nextPost); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
		nextPost = time.Now().Add(time.Duration(d.config.postInterval.pick()) * time.Millisecond)
		resp, err := d.request(ctx, network, http.MethodPost, session, strconv.FormatUint(sequence, 10), bytes.NewReader(buffer[:n]))
		if err == nil {
			_, err = io.Copy(io.Discard, resp)
			resp.abort()
		}
		if err != nil {
			if ctx.Err() == nil {
				c.fail(err)
			}
			return
		}
		sequence++
		if readErr != nil {
			// Xray has no packet-up EOF signal. Finish accepted bytes and leave
			// the GET open until peer completion or the caller closes the session.
			return
		}
	}
}

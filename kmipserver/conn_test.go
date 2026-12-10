package kmipserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ovh/kmip-go"

	"github.com/stretchr/testify/require"
)

// blockingWriteConn is a connection whose writes block until release is closed, then fail. Closing the
// connection unblocks the reads, but not the writes.
type blockingWriteConn struct {
	net.Conn
	writing chan struct{}
	release chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (c *blockingWriteConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *blockingWriteConn) Write([]byte) (int, error) {
	close(c.writing)
	<-c.release
	return 0, errors.New("write failed")
}

func (c *blockingWriteConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// logRecorder records the messages logged.
type logRecorder struct {
	mu   sync.Mutex
	msgs []string
}

func (r *logRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *logRecorder) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *logRecorder) WithGroup(string) slog.Handler            { return r }
func (r *logRecorder) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, rec.Message)
	return nil
}

func (r *logRecorder) logged(msg string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.msgs {
		if m == msg {
			return true
		}
	}
	return false
}

// TestTerminateKeepsTxOpen checks that terminating a connection doesn't close its send channel: a send
// which read the channel just before the termination would then write to a closed channel, and panic.
// The race itself is too narrow to be reproduced reliably, so the test checks the invariant preventing it.
func TestTerminateKeepsTxOpen(t *testing.T) {
	nc := &blockingWriteConn{writing: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	c := newConn(nc, t.Context(), slog.New(slog.DiscardHandler), 0)
	require.NoError(t, c.terminate(io.ErrClosedPipe))

	// A send to a closed channel is always ready, so it is always picked, and panics.
	require.NotPanics(t, func() {
		select {
		case c.tx <- txMsg{msg: &kmip.ResponseMessage{}, err: make(chan error, 1)}:
		default:
		}
	})
	require.Error(t, c.send(&kmip.ResponseMessage{}))
}

// TestWriteloopExitsAfterSendReturned checks that the writeloop doesn't block reporting a write error to a
// send which has returned already, as the connection was canceled during the write.
func TestWriteloopExitsAfterSendReturned(t *testing.T) {
	nc := &blockingWriteConn{writing: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	logs := &logRecorder{}
	c := newConn(nc, t.Context(), slog.New(logs), 0)

	sent := make(chan error, 1)
	go func() { sent <- c.send(&kmip.ResponseMessage{}) }()

	<-nc.writing
	c.cancel(io.ErrClosedPipe)
	require.Error(t, <-sent)

	close(nc.release)
	require.Eventually(t, func() bool { return logs.logged("Exiting writeloop") }, time.Second, time.Millisecond)
}

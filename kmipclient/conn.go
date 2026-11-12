package kmipclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/ttlv"
)

type recvMsg struct {
	msg any
}

func (msg *recvMsg) DecodeTTLV(d *ttlv.Decoder) error {
	switch d.Tag() {
	case kmip.TagRequestMessage:
		msg.msg = new(kmip.RequestMessage)
	case kmip.TagResponseMessage:
		msg.msg = new(kmip.ResponseMessage)
	default:
		return fmt.Errorf("Unexpected tag %q", ttlv.TagString(d.Tag()))
	}
	return d.Any(&msg.msg)
}

type rxMsg struct {
	msg *kmip.ResponseMessage
}

type txMsg struct {
	msg *kmip.RequestMessage
	err chan<- error
}

type conn struct {
	stream ttlv.Stream
	rx     chan rxMsg
	// tx is never closed, as send may be writing to it at any time: c.ctx tells the loops to stop.
	tx     chan txMsg
	ctx    context.Context
	cancel func(error)
	closed atomic.Bool
}

// newConn initializes and returns a new conn instance using the provided net.Conn.
// It sets up the internal context with cancellation support, initializes the transmit (tx)
// and receive (rx) channels, and starts the read and write goroutines for handling
// communication. The returned conn is ready for use in sending and receiving messages.
//
// Parameters:
//   - netCon: The underlying network connection to use for KMIP communication.
//
// Returns:
//   - *conn: A pointer to the initialized connection object.
//
// Errors:
//   - This function does not return errors directly. Errors may be encountered asynchronously
//     in the readloop or writeloop goroutines if the network connection fails.
func newConn(netCon net.Conn, maxMessageSize int) *conn {
	ctx, cancel := context.WithCancelCause(context.Background())
	c := &conn{
		stream: ttlv.NewStream(netCon, maxMessageSize),
		tx:     make(chan txMsg),
		rx:     make(chan rxMsg),
		ctx:    ctx,
		cancel: cancel,
		closed: atomic.Bool{},
	}
	go c.readloop()
	go c.writeloop()
	return c
}

// Close safely closes the connection. If the connection is already closed,
// it returns nil immediately. Otherwise, it marks the connection as closed
// and terminates it, returning any error encountered during termination.
func (c *conn) Close() error {
	if c.closed.Swap(true) {
		// Server is already closed. Nothing to do
		return nil
	}
	// println("Closing connection")
	// TODO: Wait exit of goroutines
	return c.terminate(net.ErrClosed)
}

// terminate gracefully shuts down the connection by canceling the server context, which stops the read
// and write loops, and closing the underlying stream.
// It accepts an error parameter to provide context for the cancellation.
// Returns any error encountered while closing the stream.
func (c *conn) terminate(err error) error {
	c.cancel(err)           // Cancel the server context
	return c.stream.Close() // Close the connection
}

// checkAvailable checks if the connection is available for use.
// It returns net.ErrClosed if the connection has been closed.
// If the provided context or the connection's internal context is done,
// it returns the corresponding context error.
// Otherwise, it returns nil indicating the connection is available.
func (c *conn) checkAvailable(ctx context.Context) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	default:
		return nil
	}
}

// readloop continuously reads messages from the underlying stream and sends them to the rx channel.
// It listens for incoming messages until the connection is closed or the context is done.
// If a message is received and is of type *kmip.ResponseMessage, it is forwarded to the rx channel.
// If an error occurs during reading, the connection is terminated and the loop exits.
// The rx channel is closed when the loop exits.
func (c *conn) readloop() {
	defer close(c.rx)
	for !c.closed.Load() {
		msg := recvMsg{}
		resp := rxMsg{}
		if err := c.stream.Recv(&msg); err != nil {
			if errors.Is(err, net.ErrClosed) {
				err = io.ErrClosedPipe
			}
			// Close the client
			_ = c.terminate(err)
			return
		}
		m, ok := msg.msg.(*kmip.ResponseMessage)
		if !ok {
			// Ignore server originated requests (for now)
			continue
		}
		resp.msg = m

		select {
		case c.rx <- resp:
		case <-c.ctx.Done():
			return
		}
	}
}

// writeloop continuously reads messages from the transmission channel (tx) and sends them over the stream.
// It handles errors during sending, propagates them back to the requester, and terminates the connection if necessary.
// The loop exits if the connection is closed or the context is done.
func (c *conn) writeloop() {
	for !c.closed.Load() {
		select {
		case req := <-c.tx:
			err := c.stream.Send(req.msg)
			if ttlv.IsErrEncoding(err) {
				// Nothing was written, so the connection is still usable.
				req.err <- err
				close(req.err)
				continue
			}
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					err = io.ErrClosedPipe
				}
				req.err <- err
				close(req.err)
				// Close the client
				_ = c.terminate(err)
				return
			}
			close(req.err)
		case <-c.ctx.Done():
			// TODO: Drain tx
			return
		}
	}
}

// send sends a KMIP request message over the connection, handling context cancellation and connection availability.
//
// It first checks if the connection is available. If not, it returns the corresponding error.
// The request message is sent asynchronously via a channel, and the function waits for either:
//   - an error response from the handler,
//   - the connection context being canceled (indicating the client is closed), or
//   - the provided context being canceled (indicating the request should be aborted).
//
// If the provided context is canceled after the message is sent, the client is terminated to prevent further use.
// The function ensures proper error propagation and resource cleanup in all cases.
//
// Parameters:
//   - ctx - The context for controlling cancellation and timeout of the send operation.
//   - msg - The KMIP request message to be sent.
//
// Returns:
//   - Whether the request may have reached the server, even if an error is returned.
//   - An error if the connection is unavailable, the send operation fails, or the context is canceled.
func (c *conn) send(ctx context.Context, msg *kmip.RequestMessage) (mayBeSent bool, err error) {
	if err := c.checkAvailable(ctx); err != nil {
		return false, err
	}
	// Buffered, so that the write loop doesn't block on an error when send has already returned.
	errCh := make(chan error, 1)
	select {
	case c.tx <- txMsg{msg: msg, err: errCh}:
		// From here on, the write loop may write the request: it may have reached the server, even if the write
		// fails. A failed write doesn't tell how much of the request was delivered: a net.Conn may report an error
		// after writing all the bytes, and a tls.Conn doesn't count the record whose write failed, even if it was
		// delivered whole.
		select {
		case err := <-errCh:
			// A request which cannot be encoded is not written at all.
			return !ttlv.IsErrEncoding(err), err
		case <-c.ctx.Done():
			// No need to close the client as c.ctx is canceled only when client is closed
			return true, context.Cause(c.ctx)
		case <-ctx.Done():
			// Close client as the request may have been sent already
			_ = c.terminate(io.ErrClosedPipe)
			return true, ctx.Err()
		}
	case <-c.ctx.Done():
		// No need to close the client as c.ctx is canceled only when client is closed
		return false, context.Cause(c.ctx)
	case <-ctx.Done():
		// No need to close the client as the request has not been sent yet
		return false, ctx.Err()
	}
}

// recv waits for a response message from the connection's receive channel or until the provided context is done.
// It returns the received *kmip.ResponseMessage or an error if the context is canceled, the connection is closed,
// or if there is an issue with the connection's availability.
//
// Parameters:
//   - ctx: The context to control cancellation and timeout.
//
// Returns:
//   - *kmip.ResponseMessage: The received response message, or nil if an error occurred.
//   - error: An error if the context is canceled, the connection is closed, or another issue occurs.
func (c *conn) recv(ctx context.Context) (*kmip.ResponseMessage, error) {
	if err := c.checkAvailable(ctx); err != nil {
		return nil, err
	}
	select {
	case resp, ok := <-c.rx:
		if !ok {
			return nil, io.ErrClosedPipe
		}
		return resp.msg, nil
	case <-c.ctx.Done():
		// No need to close the client as c.ctx is canceled only when client is closed
		return nil, context.Cause(c.ctx)
	case <-ctx.Done():
		// Close the client to cancel the operation on server
		_ = c.terminate(io.ErrClosedPipe)
		return nil, ctx.Err()
	}
}

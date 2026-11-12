package kmipclient

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/payloads"
)

// executingServerConn is a connection to a server which executes the request it receives, then closes the
// connection without answering. Its Write only returns at the end of the test: the client sees the connection
// closed while the write of the request is still in progress.
type executingServerConn struct {
	net.Conn
	received chan struct{}
	once     sync.Once
	release  <-chan struct{}
	requests *atomic.Int32
}

func (c *executingServerConn) Write(p []byte) (int, error) {
	c.requests.Add(1)
	c.once.Do(func() { close(c.received) })
	<-c.release
	return len(p), nil
}

func (c *executingServerConn) Read([]byte) (int, error) {
	<-c.received
	return 0, io.EOF
}

func (c *executingServerConn) Close() error { return nil }

func TestRoundTrip_RequestNotSentAgainWhenClosedDuringItsWrite(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var requests atomic.Int32
	dial := func(context.Context) (net.Conn, error) {
		return &executingServerConn{received: make(chan struct{}), release: release, requests: &requests}, nil
	}
	tr, err := newStreamTransport(context.Background(), dial, 0)
	require.NoError(t, err)

	msg := kmip.NewRequestMessage(kmip.V1_4, &payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey})
	_, err = tr.RoundTrip(context.Background(), &msg)
	require.ErrorIs(t, err, io.EOF)
	require.EqualValues(t, 1, requests.Load(), "the Create may have been executed, it must not be sent again")
}

// closedServerConn is a connection already closed by the server: its writes fail without writing anything.
type closedServerConn struct {
	net.Conn
	requests *atomic.Int32
	closed   chan struct{}
	once     sync.Once
}

func (c *closedServerConn) Write([]byte) (int, error) {
	c.requests.Add(1)
	return 0, io.ErrClosedPipe
}

func (c *closedServerConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *closedServerConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// TestRoundTrip_RequestNotSentAgainWhenItsWriteFailed checks that a failed write is not taken as a proof that
// the request was not delivered, even when the write reports that nothing was written: a tls.Conn doesn't count
// the record whose write failed, even if the underlying connection delivered it whole.
func TestRoundTrip_RequestNotSentAgainWhenItsWriteFailed(t *testing.T) {
	var requests atomic.Int32
	dial := func(context.Context) (net.Conn, error) {
		return &closedServerConn{requests: &requests, closed: make(chan struct{})}, nil
	}
	tr, err := newStreamTransport(context.Background(), dial, 0)
	require.NoError(t, err)

	msg := kmip.NewRequestMessage(kmip.V1_4, &payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey})
	_, err = tr.RoundTrip(context.Background(), &msg)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.EqualValues(t, 1, requests.Load(), "the Create may have been delivered, it must not be sent again")
}

// deadConn is a connection closed by the server before any request is sent: the client reads the end of the
// connection at once.
type deadConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *deadConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *deadConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestRoundTrip_RequestSentAgainWhenTheConnectionWasClosedBefore(t *testing.T) {
	var requests, dials atomic.Int32
	dead := &deadConn{closed: make(chan struct{})}
	dial := func(context.Context) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return dead, nil
		}
		return &closedServerConn{requests: &requests, closed: make(chan struct{})}, nil
	}
	tr, err := newStreamTransport(context.Background(), dial, 0)
	require.NoError(t, err)
	// The client noticed the end of the connection before the request.
	<-dead.closed

	msg := kmip.NewRequestMessage(kmip.V1_4, &payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey})
	_, err = tr.RoundTrip(context.Background(), &msg)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.EqualValues(t, 2, dials.Load(), "the Create was not sent on the closed connection, it must be sent on a new one")
	require.EqualValues(t, 1, requests.Load())
}

// TestRoundTrip_LocateOfFreshObjectsNotSentAgain checks that a batch locating fresh objects is not sent again
// after a lost response, as it may have consumed a fresh object, while a plain Locate is.
func TestRoundTrip_LocateOfFreshObjectsNotSentAgain(t *testing.T) {
	fresh := []kmip.Attribute{{AttributeName: kmip.AttributeNameFresh, AttributeValue: true}}
	for _, tc := range []struct {
		name  string
		batch []kmip.OperationPayload
		sent  int32
	}{
		{"plain Locate", []kmip.OperationPayload{&payloads.LocateRequestPayload{}}, 1 + streamReconnectAttempts},
		{"Locate of the group default", []kmip.OperationPayload{
			&payloads.LocateRequestPayload{ObjectGroupMember: kmip.ObjectGroupMemberDefault},
		}, 1 + streamReconnectAttempts},
		{"Locate of the group fresh objects", []kmip.OperationPayload{
			&payloads.LocateRequestPayload{ObjectGroupMember: kmip.ObjectGroupMemberFresh},
		}, 1},
		{"Locate on the Fresh attribute then Get", []kmip.OperationPayload{
			&payloads.LocateRequestPayload{MaximumItems: 1, Attribute: fresh},
			&payloads.GetRequestPayload{},
		}, 1},
		{"KMIP 2.0 Locate on the Fresh attribute then Get", []kmip.OperationPayload{
			&payloads.LocateRequestPayload{MaximumItems: 1, Attributes: &kmip.Attributes{Attribute: fresh}},
			&payloads.GetRequestPayload{},
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			var requests atomic.Int32
			// The server receives the request, then closes the connection without answering.
			dial := func(context.Context) (net.Conn, error) {
				return &executingServerConn{received: make(chan struct{}), release: release, requests: &requests}, nil
			}
			tr, err := newStreamTransport(context.Background(), dial, 0)
			require.NoError(t, err)

			msg := kmip.NewRequestMessage(kmip.V1_4, tc.batch...)
			_, err = tr.RoundTrip(context.Background(), &msg)
			require.Error(t, err)
			require.Equal(t, tc.sent, requests.Load())
		})
	}
}

// writtenThenFailedConn is a connection whose writes deliver the whole request, then report an error, as the
// io.Writer contract allows.
type writtenThenFailedConn struct {
	net.Conn
	requests *atomic.Int32
	closed   chan struct{}
	once     sync.Once
}

func (c *writtenThenFailedConn) Write(p []byte) (int, error) {
	c.requests.Add(1)
	return len(p), io.ErrClosedPipe
}

func (c *writtenThenFailedConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *writtenThenFailedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestRoundTrip_RequestNotSentAgainWhenWrittenWithAnError(t *testing.T) {
	var requests atomic.Int32
	dial := func(context.Context) (net.Conn, error) {
		return &writtenThenFailedConn{requests: &requests, closed: make(chan struct{})}, nil
	}
	tr, err := newStreamTransport(context.Background(), dial, 0)
	require.NoError(t, err)

	msg := kmip.NewRequestMessage(kmip.V1_4, &payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey})
	_, err = tr.RoundTrip(context.Background(), &msg)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.EqualValues(t, 1, requests.Load(), "the Create was written whole, it must not be sent again")
}

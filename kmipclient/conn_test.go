package kmipclient

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/payloads"
)

func TestSendNotEncodable(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	c := newConn(client, 0)
	defer c.Close()

	msg := kmip.NewRequestMessage(kmip.V1_4, &payloads.GetAttributesResponsePayload{Attribute: []kmip.Attribute{
		{AttributeName: kmip.AttributeNameLeaseTime, AttributeValue: -time.Second},
	}})
	sent, err := c.send(t.Context(), &msg)
	require.ErrorContains(t, err, "interval cannot be negative")
	require.False(t, sent)

	// The connection is still usable.
	go func() { _, _ = io.Copy(io.Discard, server) }()
	_, err = c.send(t.Context(), &kmip.RequestMessage{})
	require.NoError(t, err)
}

// TestTerminateKeepsTxOpen checks that terminating a connection doesn't close its send channel: a send
// which read the channel just before the termination would then write to a closed channel, and panic.
// The race itself is too narrow to be reproduced reliably, so the test checks the invariant preventing it.
func TestTerminateKeepsTxOpen(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	c := newConn(client, 0)
	require.NoError(t, c.terminate(io.ErrClosedPipe))

	// A send to a closed channel is always ready, so it is always picked, and panics.
	require.NotPanics(t, func() {
		select {
		case c.tx <- txMsg{msg: &kmip.RequestMessage{}, err: make(chan error, 1)}:
		default:
		}
	})
	_, err := c.send(t.Context(), &kmip.RequestMessage{})
	require.Error(t, err)
}

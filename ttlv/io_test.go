package ttlv

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nopCloser wraps an io.ReadWriter to satisfy io.ReadWriteCloser.
type nopCloser struct {
	io.ReadWriter
}

func (nopCloser) Close() error { return nil }

// bufferSpy serves a fixed payload and records the largest buffer Recv asked it to fill, which is the
// size of the buffer Recv has allocated so far.
type bufferSpy struct {
	data    []byte
	largest int
}

func (s *bufferSpy) Read(p []byte) (int, error) {
	s.largest = max(s.largest, len(p))
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, nil
}

func (s *bufferSpy) Write(p []byte) (int, error) { return len(p), nil }

func TestStream_Recv_HeaderAnnouncingAHugeMessage(t *testing.T) {
	// A header alone, announcing a 1 GB value which is never sent.
	header := []byte{0x42, 0x00, 0x78, byte(TypeStructure), 0x40, 0x00, 0x00, 0x00}

	for _, maxSize := range []int{0, -1, DefaultMaxMessageSize} {
		spy := &bufferSpy{data: header}
		stream := NewStream(nopCloser{spy}, maxSize)
		var out Value
		// The message is never completed, so Recv ends on the stream rather than on the header.
		require.Error(t, stream.Recv(&out))
		// The announced size must not have been allocated, even with no max size to reject it.
		assert.Less(t, spy.largest, 1<<20, "max size %d", maxSize)
	}
}

func TestStream_Recv_MaxMessageSize(t *testing.T) {
	// Build a valid TTLV message: tag(3 bytes) + type(1 byte) + length(4 bytes) + value
	enc := NewTTLVEncoder()
	enc.TextString(0x42007c, "hello world")
	data := enc.Bytes()

	t.Run("rejected when message exceeds max size", func(t *testing.T) {
		stream := NewStream(nopCloser{bytes.NewBuffer(data)}, 8) // limit smaller than message
		var out any
		err := stream.Recv(&out)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrMessageTooLarge))
		// Stream.Recv wraps the sentinel in ErrEncoding so that kmipserver's
		// IsErrEncoding routing still produces a structured KMIP error response.
		assert.True(t, IsErrEncoding(err))
	})

	t.Run("accepted when message fits max size", func(t *testing.T) {
		stream := NewStream(nopCloser{bytes.NewBuffer(data)}, len(data)+100)
		var out Value
		err := stream.Recv(&out)
		require.NoError(t, err)
	})

	t.Run("no limit when max size is zero", func(t *testing.T) {
		stream := NewStream(nopCloser{bytes.NewBuffer(data)}, 0)
		var out Value
		err := stream.Recv(&out)
		require.NoError(t, err)
	})

	t.Run("no limit when max size is negative", func(t *testing.T) {
		stream := NewStream(nopCloser{bytes.NewBuffer(data)}, -1)
		var out Value
		err := stream.Recv(&out)
		require.NoError(t, err)
	})
}

func TestStream_Send_NotEncodable(t *testing.T) {
	out := &bytes.Buffer{}
	stream := NewStream(nopCloser{out}, 0)

	err := stream.Send(Value{Tag: 0x42007c, Value: -time.Second})
	require.ErrorContains(t, err, "interval cannot be negative")
	require.True(t, IsErrEncoding(err))
	require.Empty(t, out.Bytes())

	// Nothing was written, so the stream can still be used.
	msg := Value{Tag: 0x42007c, Value: time.Second}
	require.NoError(t, stream.Send(msg))
	require.Equal(t, MarshalTTLV(msg), out.Bytes())
}

func TestStream_Recv_LargeMessageInChunks(t *testing.T) {
	enc := NewTTLVEncoder()
	enc.ByteString(0x42007c, bytes.Repeat([]byte{0xAB}, 100_000))
	data := enc.Bytes()

	stream := NewStream(nopCloser{struct {
		io.Reader
		io.Writer
	}{iotest.HalfReader(bytes.NewReader(data)), io.Discard}}, 0)
	var out Value
	require.NoError(t, stream.Recv(&out))
	require.Len(t, out.Value, 100_000)
}

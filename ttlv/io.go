package ttlv

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
)

// DefaultMaxMessageSize is the default maximum allowed size in bytes for a single KMIP message.
const DefaultMaxMessageSize = 1 * 1024 * 1024 // 1 MB

// ErrMessageTooLarge is returned (wrapped) by Stream.Recv when the incoming
// message would exceed the configured max size. Use errors.Is to detect it.
var ErrMessageTooLarge = errors.New("ttlv: message exceeds max size")

// computeNeededBytes calculates the number of bytes needed to process a TTLV-encoded buffer.
// If the buffer length is less than 8 bytes, it returns 8 as the minimum required size.
// Otherwise, it returns 8 plus the padded length of the TTLV value announced by its header.
//
// The header is not validated yet, as the rest of the message is still to be received: the length is
// computed as an uint64, as an uint32 doesn't fit in an int on 32 bits platforms, where a huge length
// would otherwise be returned as a negative size.
func computeNeededBytes(buf []byte) int {
	if len(buf) < 8 {
		return 8
	}
	length := uint64(binary.BigEndian.Uint32(buf[4:8]))
	needed := 8 + length + (8-length%8)%8
	if needed > math.MaxInt {
		// The size is how many bytes are left to read, never how many to allocate, so the maximum is a
		// safe stand-in: the stream ends long before that many bytes are received.
		return math.MaxInt
	}
	return int(needed)
}

// Stream is a helper type to wrap io.ReadWrite stream to serialize and deserialize
// binary TTLV encoded golang types to / from the stream.
type Stream struct {
	inner io.ReadWriteCloser
	max   int
}

// NewStream creates a new TTLV stream around the given I/O stream.
// If maxSize is greater than 0, then it will limit the maximum allowed
// size in bytes for a message to receive.
func NewStream(inner io.ReadWriteCloser, maxSize int) Stream {
	return Stream{
		inner: inner,
		max:   maxSize,
	}
}

// Close closes the inner stream.
func (s *Stream) Close() error {
	if s.inner == nil {
		return nil
	}
	return s.inner.Close()
}

// Send serializes to TTLV binary the given `msg` then writes it to the inner stream.
// If `msg` cannot be encoded, it returns an [ErrEncoding] and writes nothing, so the stream is still usable.
func (s *Stream) Send(msg any) error {
	data, err := encodeMessage(msg)
	if err != nil {
		return err
	}
	_, err = s.inner.Write(data)
	return err
}

// encodeMessage is [MarshalTTLV], which panics on a value which cannot be encoded, returning an error instead.
func encodeMessage(msg any) (data []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = Errorf("cannot encode the message: %v", r)
		}
	}()
	return MarshalTTLV(msg), nil
}

// Recv reads the next TTLV binary payload from the inner stream, then deserialize it into the value pointed
// by `msg`. Note that `msg` must be a pointer.
func (s *Stream) Recv(msg any) error {
	read := 0
	buf := make([]byte, 512)
	need := 8
	for {
		// Grow the buffer with the received data, rather than allocating at once the size announced by
		// the header: the header is not validated yet, so 8 bytes are otherwise enough to make the
		// receiver allocate gigabytes, whatever the max size allows. The buffer is doubled, up to what
		// is still needed: both terms are differences of sizes which already hold in an int, as
		// doubling the length itself would overflow on 32 bits platforms.
		if read == len(buf) {
			buf = slices.Grow(buf, min(need-len(buf), len(buf)))
			buf = buf[:cap(buf)]
		}
		n, err := s.inner.Read(buf[read:min(need, len(buf))])
		if err != nil {
			return err
		}
		if n == 0 {
			if read == 0 {
				return io.ErrUnexpectedEOF
			}
			return io.EOF
		}
		read += n
		need = computeNeededBytes(buf[:read])
		if s.max > 0 && need > s.max {
			// Errorf wraps in ErrEncoding (so kmipserver's IsErrEncoding check
			// still routes this to a structured KMIP error response); %w embeds
			// the sentinel for callers who use errors.Is.
			return Errorf("%w: max allowed is %d bytes", ErrMessageTooLarge, s.max)
		}
		if read >= need {
			return UnmarshalTTLV(buf[:need], msg)
		}
	}
}

// RoundTrip simply performs a Send() followed by a Recv(),
// sending `req` then receiving `resp`.
func (s *Stream) RoundTrip(req, resp any) error {
	if err := s.Send(req); err != nil {
		return err
	}
	return s.Recv(resp)
}

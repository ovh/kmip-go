package ttlv

import (
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeValue(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enc       func() Encoder
		marshal   func(any) []byte
		unmarshal func([]byte, any) error
	}{
		{"TTLV", NewTTLVEncoder, MarshalTTLV, UnmarshalTTLV},
		{"XML", NewXMLEncoder, MarshalXML, UnmarshalXML},
	} {

		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().Round(time.Second)
			enc := tc.enc()
			enc.Struct(12, func(e *Encoder) {
				enc.Integer(1, 1)
				enc.BigInteger(2, big.NewInt(2))
				enc.LongInteger(3, 3)
				enc.Bool(4, true)
				enc.ByteString(5, []byte{5})
				enc.TextString(6, "6")
				enc.DateTime(7, now)
				enc.Interval(8, 8*time.Second)
				enc.Enum(0, 9, 9)
				enc.DateTimeExtended(10, now.Add(123456*time.Microsecond))
			})

			bytes := enc.Bytes()

			val := Value{}
			err := tc.unmarshal(bytes, &val)
			assert.NoError(t, err)
			marsh := tc.marshal(val)
			assert.Equal(t, bytes, marsh)
		})
	}
}

func TestDateTimeExtendedField(t *testing.T) {
	type payload struct {
		Date DateTimeExtended `ttlv:"0x540001"`
	}
	date := time.Date(2026, 12, 4, 13, 37, 0, 123456789, time.UTC)

	for _, tc := range []struct {
		name string
		enc  func() Encoder
		dec  func([]byte) (Decoder, error)
	}{
		{"TTLV", NewTTLVEncoder, NewTTLVDecoder},
		{"XML", NewXMLEncoder, NewXMLDecoder},
		{"JSON", NewJSONEncoder, NewJSONDecoder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc := tc.enc()
			enc.TagAny(0x540000, &payload{Date: DateTimeExtended{date}})
			data := enc.Bytes()

			dec, err := tc.dec(data)
			require.NoError(t, err)
			val := Value{}
			require.NoError(t, dec.TagAny(0x540000, &val))
			field := val.Value.(Struct)[0]
			require.IsType(t, DateTimeExtended{}, field.Value, "encoded as a Date Time Extended")

			dec, err = tc.dec(data)
			require.NoError(t, err)
			got := payload{}
			require.NoError(t, dec.TagAny(0x540000, &got))
			require.Equal(t, date.UnixMicro(), got.Date.UnixMicro(), "the microseconds are kept")
			require.Zero(t, got.Date.Nanosecond()%1000, "the nanoseconds are dropped")
		})
	}
}

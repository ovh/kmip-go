package kmip_test

import (
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/kmiptest"
	"github.com/ovh/kmip-go/payloads"
	"github.com/ovh/kmip-go/ttlv"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExtensionInformation_WithoutVersion checks that without protocol version, the type of the encoded Extension Type
// tells if it's the KMIP 1.x integer or the KMIP 2.0 enumeration.
func TestExtensionInformation_WithoutVersion(t *testing.T) {
	for name, want := range map[string]kmip.ExtensionInformation{
		"1.x":  {ExtensionName: "ext", ExtensionTag: 0x540001, ExtensionType: 7},
		"2.0":  {ExtensionName: "ext", ExtensionTag: 0x540001, ExtensionTypeV2: kmip.ItemTypeTextString, ExtensionDescription: "desc"},
		"both": {ExtensionName: "ext", ExtensionType: 7, ExtensionTypeV2: kmip.ItemTypeTextString},
		"none": {ExtensionName: "ext", ExtensionDescription: "desc"},
	} {
		for format, codec := range map[string]struct {
			marshal   func(any) []byte
			unmarshal func([]byte, any) error
		}{
			"TTLV": {ttlv.MarshalTTLV, ttlv.UnmarshalTTLV},
			"XML":  {ttlv.MarshalXML, ttlv.UnmarshalXML},
			"JSON": {ttlv.MarshalJSON, ttlv.UnmarshalJSON},
		} {
			t.Run(name+"/"+format, func(t *testing.T) {
				got := kmip.ExtensionInformation{}
				require.NoError(t, codec.unmarshal(codec.marshal(&want), &got))
				require.Equal(t, want, got)
			})
		}
	}
}

func TestEncodeDecodeRequest(t *testing.T) {
	msg := kmip.NewRequestMessage(kmip.V1_4, &payloads.DiscoverVersionsRequestPayload{
		ProtocolVersion: []kmip.ProtocolVersion{kmip.V1_4, kmip.V1_0},
	}, &payloads.DiscoverVersionsRequestPayload{})

	for _, tc := range []struct {
		name      string
		marshal   func(any) []byte
		unmarshal func([]byte, any) error
	}{
		{"TTLV", ttlv.MarshalTTLV, ttlv.UnmarshalTTLV},
		{"XML", ttlv.MarshalXML, ttlv.UnmarshalXML},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bytes := tc.marshal(&msg)

			nmsg := kmip.RequestMessage{}
			err := tc.unmarshal(bytes, &nmsg)
			require.NoError(t, err)

			assert.Equal(t, msg, nmsg)
		})
	}

}

var messageFormats = []struct {
	name      string
	marshal   func(any) []byte
	unmarshal func([]byte, any) error
}{
	{"TTLV", ttlv.MarshalTTLV, ttlv.UnmarshalTTLV},
	{"XML", ttlv.MarshalXML, ttlv.UnmarshalXML},
	{"JSON", ttlv.MarshalJSON, ttlv.UnmarshalJSON},
}

// childFields returns the values of the fields with the given tag, in the parent structures of a generically decoded message.
func childFields(msg ttlv.Value, parent, tag int) []any {
	var values []any
	for _, field := range msg.Value.(ttlv.Struct) {
		if field.Tag != parent {
			continue
		}
		for _, child := range field.Value.(ttlv.Struct) {
			if child.Tag == tag {
				values = append(values, child.Value)
			}
		}
	}
	return values
}

func TestRequestHeaderAsynchronousIndicator(t *testing.T) {
	tru, fals := true, false
	for _, tc := range []struct {
		name    string
		version kmip.ProtocolVersion
		v1      *bool
		v2      kmip.AsynchronousIndicator
		// The Asynchronous Indicator values expected on the wire.
		wire []any
		// The header fields expected after decoding.
		wantV1 *bool
		wantV2 kmip.AsynchronousIndicator
	}{
		{"v1.4 boolean", kmip.V1_4, &tru, 0, []any{true}, &tru, 0},
		{"v1.4 false boolean", kmip.V1_4, &fals, 0, []any{false}, &fals, 0},
		{"v1.4 drops the enumeration", kmip.V1_4, &tru, kmip.AsynchronousIndicatorOptional, []any{true}, &tru, 0},
		{"v1.4 omitted", kmip.V1_4, nil, kmip.AsynchronousIndicatorOptional, nil, nil, 0},
		{"v2.0 enumeration", kmip.V2_0, nil, kmip.AsynchronousIndicatorOptional, []any{ttlv.Enum(kmip.AsynchronousIndicatorOptional)}, nil, kmip.AsynchronousIndicatorOptional},
		{"v2.0 drops the boolean", kmip.V2_0, &tru, kmip.AsynchronousIndicatorMandatory, []any{ttlv.Enum(kmip.AsynchronousIndicatorMandatory)}, nil, kmip.AsynchronousIndicatorMandatory},
		{"v2.0 omitted", kmip.V2_0, &tru, 0, nil, nil, 0},
	} {
		for _, f := range messageFormats {
			t.Run(tc.name+"/"+f.name, func(t *testing.T) {
				msg := kmip.NewRequestMessage(tc.version, &payloads.DiscoverVersionsRequestPayload{})
				msg.Header.AsynchronousIndicator = tc.v1
				msg.Header.AsynchronousIndicatorV2 = tc.v2
				data := f.marshal(&msg)

				raw := ttlv.Value{}
				require.NoError(t, f.unmarshal(data, &raw))
				require.Equal(t, tc.wire, childFields(raw, kmip.TagRequestHeader, kmip.TagAsynchronousIndicator), "Asynchronous Indicator on the wire")

				got := kmip.RequestMessage{}
				require.NoError(t, f.unmarshal(data, &got))
				require.Equal(t, tc.wantV1, got.Header.AsynchronousIndicator)
				require.Equal(t, tc.wantV2, got.Header.AsynchronousIndicatorV2)
			})
		}
	}
}

func TestRequestBatchItemEphemeral(t *testing.T) {
	tru, fals := true, false
	for _, tc := range []struct {
		name      string
		version   kmip.ProtocolVersion
		ephemeral *bool
		// The Ephemeral values expected on the wire.
		wire []any
		// The Ephemeral field expected after decoding.
		want *bool
	}{
		{"v1.4 drops true", kmip.V1_4, &tru, nil, nil},
		{"v1.4 drops false", kmip.V1_4, &fals, nil, nil},
		{"v1.4 omitted", kmip.V1_4, nil, nil, nil},
		{"v2.0 true", kmip.V2_0, &tru, []any{true}, &tru},
		{"v2.0 false", kmip.V2_0, &fals, []any{false}, &fals},
		{"v2.0 omitted", kmip.V2_0, nil, nil, nil},
	} {
		for _, f := range messageFormats {
			t.Run(tc.name+"/"+f.name, func(t *testing.T) {
				msg := kmip.NewRequestMessage(tc.version, &payloads.DiscoverVersionsRequestPayload{})
				msg.BatchItem[0].Ephemeral = tc.ephemeral
				data := f.marshal(&msg)

				raw := ttlv.Value{}
				require.NoError(t, f.unmarshal(data, &raw))
				require.Equal(t, tc.wire, childFields(raw, kmip.TagBatchItem, kmip.TagEphemeral), "Ephemeral on the wire")

				got := kmip.RequestMessage{}
				require.NoError(t, f.unmarshal(data, &got))
				require.Equal(t, tc.want, got.BatchItem[0].Ephemeral)
			})
		}
	}
}

func TestDecodeReusedBatchItems(t *testing.T) {
	decode := func(t *testing.T, item, into any) {
		t.Helper()
		enc := ttlv.NewTTLVEncoder()
		enc.TagAny(kmip.TagBatchItem, item)
		dec, err := ttlv.NewTTLVDecoder(enc.Bytes())
		require.NoError(t, err)
		require.NoError(t, dec.TagAny(kmip.TagBatchItem, into))
	}

	t.Run("Request", func(t *testing.T) {
		ephemeral := true
		first := kmip.RequestBatchItem{
			Operation:         kmip.OperationDiscoverVersions,
			Ephemeral:         &ephemeral,
			UniqueBatchItemID: []byte{0x01},
			RequestPayload:    &payloads.DiscoverVersionsRequestPayload{},
		}
		second := kmip.RequestBatchItem{
			Operation:      kmip.OperationDiscoverVersions,
			RequestPayload: &payloads.DiscoverVersionsRequestPayload{},
		}
		item := kmip.RequestBatchItem{}
		decode(t, &first, &item)
		require.Equal(t, first, item)
		decode(t, &second, &item)
		require.Equal(t, second, item)
	})

	t.Run("Response", func(t *testing.T) {
		first := kmip.ResponseBatchItem{
			Operation:         kmip.OperationDiscoverVersions,
			UniqueBatchItemID: []byte{0x01},
			ResultStatus:      kmip.ResultStatusOperationFailed,
			ResultReason:      kmip.ResultReasonGeneralFailure,
			ResultMessage:     "failure",
		}
		second := kmip.ResponseBatchItem{
			Operation:       kmip.OperationDiscoverVersions,
			ResultStatus:    kmip.ResultStatusSuccess,
			ResponsePayload: &payloads.DiscoverVersionsResponsePayload{},
		}
		item := kmip.ResponseBatchItem{}
		decode(t, &first, &item)
		require.Equal(t, first, item)
		decode(t, &second, &item)
		require.Equal(t, second, item)
	})
}

func TestEncodeDecodeResponse(t *testing.T) {
	msg := kmip.ResponseMessage{
		Header: kmip.ResponseHeader{
			ProtocolVersion: kmip.V1_2,
			TimeStamp:       time.Now().Round(time.Second),
			BatchCount:      1,
		},
		BatchItem: []kmip.ResponseBatchItem{
			{
				Operation: kmip.OperationDiscoverVersions,
				ResponsePayload: &payloads.DiscoverVersionsResponsePayload{
					ProtocolVersion: []kmip.ProtocolVersion{
						kmip.V1_4, kmip.V1_0,
					},
				},
			},
		},
	}
	for _, tc := range []struct {
		name      string
		marshal   func(any) []byte
		unmarshal func([]byte, any) error
	}{
		{"TTLV", ttlv.MarshalTTLV, ttlv.UnmarshalTTLV},
		{"XML", ttlv.MarshalXML, ttlv.UnmarshalXML},
	} {
		bytes := tc.marshal(&msg)

		nmsg := kmip.ResponseMessage{}
		err := tc.unmarshal(bytes, &nmsg)
		require.NoError(t, err)

		assert.Equal(t, msg, nmsg)
	}
}

func BenchmarkKmipEncode(b *testing.B) {
	msg := kmip.NewRequestMessage(kmip.V1_4, &payloads.DiscoverVersionsRequestPayload{
		ProtocolVersion: []kmip.ProtocolVersion{kmip.V1_4, kmip.V1_0},
	}, &payloads.DiscoverVersionsRequestPayload{
		ProtocolVersion: []kmip.ProtocolVersion{kmip.V1_4, kmip.V1_0},
	})
	enc := ttlv.NewTTLVEncoder()
	enc.Any(&msg)
	b.ResetTimer()
	for range b.N {
		enc.Clear()
		enc.Any(&msg)
	}
}

func BenchmarkKmipDecode(b *testing.B) {
	data, _ := hex.DecodeString("42007801000000A04200770100000038420069010000002042006A0200000004000000010000000042006B0200000004000000040000000042000D0200000004000000010000000042000F010000005842005C05000000040000001E000000004200930800000010B28CED4885814A6AAFF3CB1552FF0A524200790100000028420069010000002042006A0200000004000000010000000042006B02000000040000000400000000")
	d := kmip.RequestMessage{}
	for range b.N {
		dec, _ := ttlv.NewTTLVDecoder(data)
		_ = dec.Any(&d)
	}
}

func TestParseAndMarshalOasisTests(t *testing.T) {
	for _, vers := range kmiptest.TestCaseVersions {
		suites := kmiptest.ListTestSuites(t, "kmiptest/testdata", vers)

		for _, e := range suites {
			name := vers + "/" + e
			t.Run(name, func(t *testing.T) {
				if slices.Contains(kmiptest.UnsupportedTestCases, name) {
					t.Skip("Test case not supported")
				}

				ts := kmiptest.LoadTestSuite(t, "kmiptest/testdata", vers, e)

				var err error
				for _, tc := range ts.TestCases {
					{
						raw := ttlv.MarshalTTLV(tc.RequestMessage)
						msg := kmip.RequestMessage{}
						err = ttlv.UnmarshalTTLV(raw, &msg)
						require.NoError(t, err)
						require.EqualValues(t, tc.RequestMessage, msg)
					}
					{
						raw := ttlv.MarshalTTLV(tc.ResponseMessage)
						msg := kmip.ResponseMessage{}
						err = ttlv.UnmarshalTTLV(raw, &msg)
						require.NoError(t, err)
						require.EqualValues(t, tc.ResponseMessage, msg)
					}
					{
						raw := ttlv.MarshalXML(tc.RequestMessage)
						msg := kmip.RequestMessage{}
						err = ttlv.UnmarshalXML(raw, &msg)
						require.NoError(t, err)
						require.EqualValues(t, tc.RequestMessage, msg)
					}
					{
						raw := ttlv.MarshalXML(tc.ResponseMessage)
						msg := kmip.ResponseMessage{}
						err = ttlv.UnmarshalXML(raw, &msg)
						require.NoError(t, err)
						require.EqualValues(t, tc.ResponseMessage, msg)
					}
					{
						raw := ttlv.MarshalJSON(tc.RequestMessage)
						msg := kmip.RequestMessage{}
						err = ttlv.UnmarshalJSON(raw, &msg)
						require.NoError(t, err)
						require.EqualValues(t, tc.RequestMessage, msg)
					}
					{
						raw := ttlv.MarshalJSON(tc.ResponseMessage)
						msg := kmip.ResponseMessage{}
						err = ttlv.UnmarshalJSON(raw, &msg)
						require.NoError(t, err)
						require.EqualValues(t, tc.ResponseMessage, msg)
					}
				}
			})
		}
	}
}

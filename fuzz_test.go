package kmip_test

import (
	"testing"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/payloads"
	"github.com/ovh/kmip-go/ttlv"
)

// fuzzSeeds returns messages covering the value types a KMIP message is made of, to seed the decoder
// fuzzing targets with inputs which are already well formed.
func fuzzSeeds() []any {
	return []any{
		kmip.NewRequestMessage(kmip.V1_4, &payloads.DiscoverVersionsRequestPayload{
			ProtocolVersion: []kmip.ProtocolVersion{kmip.V1_4},
		}),
		kmip.NewRequestMessage(kmip.V1_4, &payloads.CreateRequestPayload{
			ObjectType: kmip.ObjectTypeSymmetricKey,
		}),
		&kmip.ResponseMessage{
			Header: kmip.ResponseHeader{ProtocolVersion: kmip.V1_4, BatchCount: 1},
			BatchItem: []kmip.ResponseBatchItem{{
				Operation:       kmip.OperationGet,
				ResultStatus:    kmip.ResultStatusSuccess,
				ResponsePayload: &payloads.GetResponsePayload{ObjectType: kmip.ObjectTypeSymmetricKey, UniqueIdentifier: "id"},
			}},
		},
	}
}

// fuzzDecoder checks that decoding untrusted messages returns an error instead of panicking. The three
// encodings are reachable without authentication, as kmipserver's HTTP handler picks the decoder from
// the Content-Type header of the request.
func fuzzDecoder(f *testing.F, marshal func(any) []byte, unmarshal func([]byte, any) error) {
	f.Helper()
	for _, seed := range fuzzSeeds() {
		f.Add(marshal(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = unmarshal(data, &kmip.RequestMessage{})
		_ = unmarshal(data, &kmip.ResponseMessage{})
	})
}

func FuzzUnmarshalTTLV(f *testing.F) { fuzzDecoder(f, ttlv.MarshalTTLV, ttlv.UnmarshalTTLV) }

func FuzzUnmarshalXML(f *testing.F) { fuzzDecoder(f, ttlv.MarshalXML, ttlv.UnmarshalXML) }

func FuzzUnmarshalJSON(f *testing.F) { fuzzDecoder(f, ttlv.MarshalJSON, ttlv.UnmarshalJSON) }

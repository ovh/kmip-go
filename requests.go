package kmip

import (
	"encoding/binary"
	"math"
	"time"

	"github.com/ovh/kmip-go/ttlv"
)

type RequestMessage struct {
	Header    RequestHeader
	BatchItem []RequestBatchItem
}

// NewRequestMessage creates a new RequestMessage with the specified protocol version and one or more operation payloads.
// It sets the current timestamp (truncated to the nearest second) in the request header and assigns a batch count
// equal to the number of payloads provided. For each payload, a RequestBatchItem is created and added to the message.
// If multiple payloads are provided, each batch item is assigned a unique batch item ID based on its index.
// Panics if the number of payloads exceeds the maximum value for an int32.
func NewRequestMessage(version ProtocolVersion, payloads ...OperationPayload) RequestMessage {
	bc := len(payloads)
	if bc > math.MaxInt32 {
		panic("too many payloads")
	}
	timestamp := time.Now().Truncate(time.Second)
	msg := RequestMessage{
		Header: RequestHeader{
			ProtocolVersion: version,
			TimeStamp:       &timestamp,
			BatchCount:      int32(bc),
		},
	}

	for i, pl := range payloads {
		item := RequestBatchItem{
			Operation:      pl.Operation(),
			RequestPayload: pl,
		}
		if len(payloads) > 1 {
			item.UniqueBatchItemID = binary.BigEndian.AppendUint64(item.UniqueBatchItemID, uint64(i))
		}
		msg.BatchItem = append(msg.BatchItem, item)
	}

	return msg
}

type RequestHeader struct {
	ProtocolVersion     ProtocolVersion `ttlv:",set-version"`
	MaximumResponseSize int32           `ttlv:",omitempty"`

	ClientCorrelationValue string `ttlv:",omitempty,version=v1.4.."`
	ServerCorrelationValue string `ttlv:",omitempty,version=v1.4.."`
	// Asynchronous Indicator is a boolean in KMIP 1.x.
	AsynchronousIndicator *bool `ttlv:",version=..v1.4"`
	// Asynchronous Indicator is an enumeration as of KMIP 2.0.
	AsynchronousIndicatorV2      AsynchronousIndicator `ttlv:"AsynchronousIndicator,omitempty,version=v2.0.."`
	AttestationCapableIndicator  *bool                 `ttlv:",version=v1.2.."`
	AttestationType              []AttestationType     `ttlv:",version=v1.2.."`
	Authentication               *Authentication
	BatchErrorContinuationOption BatchErrorContinuationOption `ttlv:",omitempty"`
	BatchOrderOption             *bool
	TimeStamp                    *time.Time
	BatchCount                   int32
}

type RequestBatchItem struct {
	Operation Operation
	// KMIP 2.0. Indicates that the Data output of the operation should not be returned to the client.
	Ephemeral         *bool
	UniqueBatchItemID []byte `ttlv:",omitempty"`
	RequestPayload    OperationPayload
	MessageExtension  *MessageExtension
}

func (pv *RequestBatchItem) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	e.Struct(tag, func(e *ttlv.Encoder) {
		e.Any(pv.Operation)
		if pv.Ephemeral != nil && e.VersionIn(V2_0, nil) {
			e.Bool(TagEphemeral, *pv.Ephemeral)
		}
		if len(pv.UniqueBatchItemID) > 0 {
			e.ByteString(TagUniqueBatchItemID, pv.UniqueBatchItemID)
		}
		e.TagAny(TagRequestPayload, pv.RequestPayload)
		e.Any(pv.MessageExtension)
	})
}

func (pv *RequestBatchItem) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		// Reset the receiver, so that the optional fields from a previous decoding are not kept.
		*pv = RequestBatchItem{}
		if err := d.Any(&pv.Operation); err != nil {
			return err
		}
		if err := d.Opt(TagEphemeral, &pv.Ephemeral); err != nil {
			return err
		}
		if err := d.Opt(TagUniqueBatchItemID, &pv.UniqueBatchItemID); err != nil {
			return err
		}
		pv.RequestPayload = newRequestPayload(pv.Operation)
		if err := d.TagAny(TagRequestPayload, &pv.RequestPayload); err != nil {
			return err
		}
		return d.Opt(TagMessageExtension, &pv.MessageExtension)
	})
}

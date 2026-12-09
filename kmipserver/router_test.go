package kmipserver

import (
	"context"
	"testing"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/payloads"

	"github.com/stretchr/testify/require"
)

// TestMiddlewarePassesItsMessage checks that the message a middleware passes to the next handler is the one
// processed, rather than the message received by the executor.
func TestMiddlewarePassesItsMessage(t *testing.T) {
	calls := 0
	exec := NewBatchExecutor()
	handlerBatchCount := int32(-1)
	exec.Route(kmip.OperationDiscoverVersions, HandleFunc(func(ctx context.Context, _ *payloads.DiscoverVersionsRequestPayload) (*payloads.DiscoverVersionsResponsePayload, error) {
		calls++
		handlerBatchCount = GetRequestHeader(ctx).BatchCount
		return &payloads.DiscoverVersionsResponsePayload{}, nil
	}))
	// Keep only the first batch item, as a middleware rejecting the others would.
	exec.Use(func(next Next, ctx context.Context, msg *kmip.RequestMessage) (*kmip.ResponseMessage, error) {
		filtered := *msg
		filtered.BatchItem = msg.BatchItem[:1]
		filtered.Header.BatchCount = 1
		return next(ctx, &filtered)
	})
	// The following middlewares receive the filtered message too, and the context holds its header.
	seen, seenBatchCount := -1, int32(-1)
	exec.Use(func(next Next, ctx context.Context, msg *kmip.RequestMessage) (*kmip.ResponseMessage, error) {
		seen = len(msg.BatchItem)
		seenBatchCount = GetRequestHeader(ctx).BatchCount
		return next(ctx, msg)
	})

	req := kmip.NewRequestMessage(kmip.V1_4, &payloads.DiscoverVersionsRequestPayload{}, &payloads.DiscoverVersionsRequestPayload{})
	resp := exec.HandleRequest(t.Context(), &req)

	require.Equal(t, 1, seen)
	require.Equal(t, int32(1), seenBatchCount)
	require.Equal(t, int32(1), handlerBatchCount)
	require.Equal(t, 1, calls)
	require.Len(t, resp.BatchItem, 1)
	require.Equal(t, kmip.ResultStatusSuccess, resp.BatchItem[0].ResultStatus)
}

// TestMiddlewareSeesTheIdPlaceholder checks that the ID placeholder stays shared by the middlewares and the
// handlers, while the request header follows the message passed down the chain.
func TestMiddlewareSeesTheIdPlaceholder(t *testing.T) {
	exec := NewBatchExecutor()
	exec.Route(kmip.OperationDiscoverVersions, HandleFunc(func(ctx context.Context, _ *payloads.DiscoverVersionsRequestPayload) (*payloads.DiscoverVersionsResponsePayload, error) {
		SetIdPlaceholder(ctx, "set-by-the-handler")
		return &payloads.DiscoverVersionsResponsePayload{}, nil
	}))
	placeholder := ""
	exec.Use(func(next Next, ctx context.Context, msg *kmip.RequestMessage) (*kmip.ResponseMessage, error) {
		resp, err := next(ctx, msg)
		placeholder = IdPlaceholder(ctx)
		return resp, err
	})

	req := kmip.NewRequestMessage(kmip.V1_4, &payloads.DiscoverVersionsRequestPayload{})
	exec.HandleRequest(t.Context(), &req)
	require.Equal(t, "set-by-the-handler", placeholder)
}

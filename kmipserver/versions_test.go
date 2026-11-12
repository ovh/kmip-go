package kmipserver

import (
	"testing"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/payloads"

	"github.com/stretchr/testify/require"
)

// TestSetSupportedProtocolVersions checks that the supported versions are answered to Discover Versions in
// decreasing order and without duplicates, so that the clients pick the highest common version, and that the
// caller's slice is left unchanged.
func TestSetSupportedProtocolVersions(t *testing.T) {
	versions := []kmip.ProtocolVersion{kmip.V1_0, kmip.V2_0, kmip.V1_4, kmip.V2_0, kmip.V1_2}
	given := append([]kmip.ProtocolVersion(nil), versions...)

	exec := NewBatchExecutor()
	exec.SetSupportedProtocolVersions(versions...)
	require.Equal(t, given, versions, "the caller's slice must not be modified")

	require.Equal(t, []kmip.ProtocolVersion{kmip.V2_0, kmip.V1_4, kmip.V1_2, kmip.V1_0}, discover(t, exec))
	// The common versions are answered in the server's order of preference.
	require.Equal(t, []kmip.ProtocolVersion{kmip.V2_0, kmip.V1_0}, discover(t, exec, kmip.V1_0, kmip.V2_0, kmip.V1_3))
}

// TestSetSupportedProtocolVersionsDefault checks that setting the default versions leaves them in decreasing
// order, for that executor and for the others, as they all share the default slice.
func TestSetSupportedProtocolVersionsDefault(t *testing.T) {
	want := []kmip.ProtocolVersion{kmip.V1_4, kmip.V1_3, kmip.V1_2, kmip.V1_1, kmip.V1_0}

	exec := NewBatchExecutor()
	exec.SetSupportedProtocolVersions()
	require.Equal(t, want, discover(t, exec))
	require.Equal(t, want, discover(t, NewBatchExecutor()))
}

// discover sends a Discover Versions request with the given versions to exec, and returns the answered ones.
func discover(t *testing.T, exec *BatchExecutor, requested ...kmip.ProtocolVersion) []kmip.ProtocolVersion {
	t.Helper()
	req := kmip.NewRequestMessage(kmip.V1_4, &payloads.DiscoverVersionsRequestPayload{ProtocolVersion: requested})
	resp := exec.HandleRequest(t.Context(), &req)
	require.Len(t, resp.BatchItem, 1)
	require.Equal(t, kmip.ResultStatusSuccess, resp.BatchItem[0].ResultStatus)
	// The default handler answers with a request payload, which has the same fields as the response one.
	switch pl := resp.BatchItem[0].ResponsePayload.(type) {
	case *payloads.DiscoverVersionsResponsePayload:
		return pl.ProtocolVersion
	case *payloads.DiscoverVersionsRequestPayload:
		return pl.ProtocolVersion
	default:
		require.Failf(t, "unexpected payload", "%T", pl)
		return nil
	}
}

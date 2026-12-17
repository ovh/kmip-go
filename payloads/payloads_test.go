package payloads_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/payloads"
	"github.com/ovh/kmip-go/ttlv"

	_ "unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPayloadsTypes(t *testing.T) {
	for op := range ttlv.EnumValues[kmip.Operation]() {
		assert.Equal(t, op, newRequestPayload(op).Operation())
		assert.Equal(t, op, newResponsePayload(op).Operation())
	}
}

//go:linkname newRequestPayload github.com/ovh/kmip-go.newRequestPayload
func newRequestPayload(op kmip.Operation) kmip.OperationPayload

//go:linkname newResponsePayload github.com/ovh/kmip-go.newResponsePayload
func newResponsePayload(op kmip.Operation) kmip.OperationPayload

var timeType = reflect.TypeOf(time.Time{})

// normalizeTimesToUTC recursively converts all time.Time fields to UTC
// so that reflect.DeepEqual works regardless of timezone differences in TTLV decoding.
func normalizeTimesToUTC(v reflect.Value) {
	switch v.Kind() {
	case reflect.Ptr:
		if !v.IsNil() {
			normalizeTimesToUTC(v.Elem())
		}
	case reflect.Struct:
		if v.Type() == timeType {
			if v.CanSet() {
				v.Set(reflect.ValueOf(v.Interface().(time.Time).UTC()))
			}
			return
		}
		for i := range v.NumField() {
			if f := v.Field(i); f.CanSet() {
				normalizeTimesToUTC(f)
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			normalizeTimesToUTC(v.Index(i))
		}
	case reflect.Interface:
		if !v.IsNil() {
			normalizeTimesToUTC(v.Elem())
		}
	}
}

func TestPayloads_Encode_Decode(t *testing.T) {
	secret := []byte("foobar")
	newSecretData := func() *kmip.SecretData {
		return &kmip.SecretData{
			SecretDataType: kmip.SecretDataTypePassword,
			KeyBlock: kmip.KeyBlock{
				KeyFormatType: kmip.KeyFormatTypeRaw,
				KeyValue:      &kmip.KeyValue{Plain: &kmip.PlainKeyValue{KeyMaterial: kmip.KeyMaterial{Bytes: &secret}}},
			},
		}
	}

	boolPtr := func(b bool) *bool { return &b }
	int32Ptr := func(i int32) *int32 { return &i }
	int64Ptr := func(i int64) *int64 { return &i }
	durationPtr := func(d time.Duration) *time.Duration { return &d }
	compromiseDate := time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC)

	newTemplateAttr := func() *kmip.TemplateAttribute {
		return &kmip.TemplateAttribute{
			Name: []kmip.Name{{NameValue: "tpl-name", NameType: kmip.NameTypeUninterpretedTextString}},
			Attribute: []kmip.Attribute{
				{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeSymmetricKey},
			},
		}
	}

	tests := []struct {
		name    string
		payload any
	}{
		// Register
		{"RegisterRequest", &payloads.RegisterRequestPayload{
			ObjectType:        kmip.ObjectTypeSecretData,
			TemplateAttribute: *newTemplateAttr(),
			Object:            newSecretData(),
		}},
		{"RegisterResponse", &payloads.RegisterResponsePayload{
			UniqueIdentifier:  "obj-registered",
			TemplateAttribute: newTemplateAttr(),
		}},

		// Import / Export
		{"ImportRequest", &payloads.ImportRequestPayload{
			UniqueIdentifier: "foo",
			ReplaceExisting:  true,
			KeyWrapType:      kmip.NotWrapped,
			Attribute: []kmip.Attribute{
				{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "bar", NameType: kmip.NameTypeUninterpretedTextString}},
				{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeSecretData},
			},
			Object: newSecretData(),
		}},
		{"ImportResponse", &payloads.ImportResponsePayload{
			UniqueIdentifier: "obj-imported",
		}},
		{"ExportRequest", &payloads.ExportRequestPayload{
			UniqueIdentifier:   "obj-export",
			KeyFormatType:      kmip.KeyFormatTypeRaw,
			KeyWrapType:        kmip.NotWrapped,
			KeyCompressionType: kmip.KeyCompressionTypeECPublicKeyTypeX9_62CompressedPrime,
			KeyWrappingSpecification: &kmip.KeyWrappingSpecification{
				WrappingMethod: kmip.WrappingMethodEncryptThenMACSign,
			},
		}},
		{"ExportResponse", &payloads.ExportResponsePayload{
			ObjectType:       kmip.ObjectTypeSecretData,
			UniqueIdentifier: "foo",
			Attribute: []kmip.Attribute{
				{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "bar", NameType: kmip.NameTypeUninterpretedTextString}},
				{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeSecretData},
			},
			Object: newSecretData(),
		}},

		// Create
		{"CreateRequest", &payloads.CreateRequestPayload{
			ObjectType:        kmip.ObjectTypeSymmetricKey,
			TemplateAttribute: *newTemplateAttr(),
		}},
		{"CreateResponse", &payloads.CreateResponsePayload{
			ObjectType:       kmip.ObjectTypeSymmetricKey,
			UniqueIdentifier: "key-1",
			Attributes:       newTemplateAttr(),
		}},

		// CreateKeyPair
		{"CreateKeyPairRequest", &payloads.CreateKeyPairRequestPayload{
			CommonTemplateAttribute:     newTemplateAttr(),
			PrivateKeyTemplateAttribute: newTemplateAttr(),
			PublicKeyTemplateAttribute:  newTemplateAttr(),
		}},
		{"CreateKeyPairResponse", &payloads.CreateKeyPairResponsePayload{
			PrivateKeyUniqueIdentifier:  "priv-1",
			PublicKeyUniqueIdentifier:   "pub-1",
			PrivateKeyTemplateAttribute: newTemplateAttr(),
			PublicKeyTemplateAttribute:  newTemplateAttr(),
		}},

		// Encrypt / Decrypt
		{"EncryptRequest", &payloads.EncryptRequestPayload{
			UniqueIdentifier:                      "key-1",
			CryptographicParameters:               &kmip.CryptographicParameters{BlockCipherMode: kmip.BlockCipherModeCBC},
			Data:                                  []byte("plaintext"),
			IVCounterNonce:                        []byte("nonce123456"),
			CorrelationValue:                      []byte("corr-1"),
			InitIndicator:                         boolPtr(true),
			FinalIndicator:                        boolPtr(false),
			AuthenticatedEncryptionAdditionalData: []byte("aad"),
		}},
		{"EncryptResponse", &payloads.EncryptResponsePayload{
			UniqueIdentifier:           "key-1",
			Data:                       []byte("ciphertext"),
			IVCounterNonce:             []byte("nonce123456"),
			CorrelationValue:           []byte("corr-1"),
			AuthenticatedEncryptionTag: []byte("tag"),
		}},
		{"DecryptRequest", &payloads.DecryptRequestPayload{
			UniqueIdentifier:                      "key-1",
			CryptographicParameters:               &kmip.CryptographicParameters{BlockCipherMode: kmip.BlockCipherModeGCM},
			Data:                                  []byte("ciphertext"),
			IVCounterNonce:                        []byte("nonce123456"),
			CorrelationValue:                      []byte("corr-2"),
			InitIndicator:                         boolPtr(false),
			FinalIndicator:                        boolPtr(true),
			AuthenticatedEncryptionAdditionalData: []byte("aad"),
			AuthenticatedEncryptionTag:            []byte("tag"),
		}},
		{"DecryptResponse", &payloads.DecryptResponsePayload{
			UniqueIdentifier: "key-1",
			Data:             []byte("plaintext"),
			CorrelationValue: []byte("corr-2"),
		}},

		// Sign / Verify
		{"SignRequest", &payloads.SignRequestPayload{
			UniqueIdentifier:        "key-sign",
			CryptographicParameters: &kmip.CryptographicParameters{HashingAlgorithm: kmip.HashingAlgorithmSHA_256},
			Data:                    []byte("data to sign"),
			DigestedData:            []byte("digested"),
			CorrelationValue:        []byte("corr-3"),
			InitIndicator:           boolPtr(true),
			FinalIndicator:          boolPtr(true),
		}},
		{"SignResponse", &payloads.SignResponsePayload{
			UniqueIdentifier: "key-sign",
			SignatureData:    []byte("signature"),
			CorrelationValue: []byte("corr-3"),
		}},
		{"SignatureVerifyRequest", &payloads.SignatureVerifyRequestPayload{
			UniqueIdentifier:        "key-verify",
			CryptographicParameters: &kmip.CryptographicParameters{HashingAlgorithm: kmip.HashingAlgorithmSHA_256},
			Data:                    []byte("data to verify"),
			DigestedData:            []byte("digested"),
			SignatureData:           []byte("signature"),
			CorrelationValue:        []byte("corr-4"),
			InitIndicator:           boolPtr(false),
			FinalIndicator:          boolPtr(false),
		}},
		{"SignatureVerifyResponse", &payloads.SignatureVerifyResponsePayload{
			UniqueIdentifier:  "key-verify",
			ValidityIndicator: kmip.ValidityIndicatorValid,
			Data:              []byte("recovered data"),
			CorrelationValue:  []byte("corr-4"),
		}},

		// Hash
		{"HashRequest", &payloads.HashRequestPayload{
			CryptographicParameters: kmip.CryptographicParameters{HashingAlgorithm: kmip.HashingAlgorithmSHA_256},
			Data:                    []byte("data to hash"),
			CorrelationValue:        []byte("corr-5"),
			InitIndicator:           boolPtr(true),
			FinalIndicator:          boolPtr(true),
		}},
		{"HashResponse", &payloads.HashResponsePayload{
			Data:             []byte("hashed-data"),
			CorrelationValue: []byte("corr-5"),
		}},
		{"HashResponse_EmptyData", &payloads.HashResponsePayload{
			CorrelationValue: []byte("corr-6"),
		}},

		// MAC
		{"MACRequest", &payloads.MACRequestPayload{
			UniqueIdentifier:        "key-mac",
			CryptographicParameters: &kmip.CryptographicParameters{},
			Data:                    []byte("data to MAC"),
			CorrelationValue:        []byte("corr-7"),
			InitIndicator:           boolPtr(true),
			FinalIndicator:          boolPtr(true),
		}},
		{"MACResponse", &payloads.MACResponsePayload{
			UniqueIdentifier: "key-mac",
			MACData:          []byte("mac-value"),
			CorrelationValue: []byte("corr-7"),
		}},
		{"MACResponse_EmptyMACData", &payloads.MACResponsePayload{
			UniqueIdentifier: "key-mac",
		}},

		// MACVerify
		{"MACVerifyRequest", &payloads.MACVerifyRequestPayload{
			UniqueIdentifier:        "key-mac-verify",
			CryptographicParameters: &kmip.CryptographicParameters{},
			Data:                    []byte("data to verify"),
			MACData:                 []byte("mac-to-verify"),
			CorrelationValue:        []byte("corr-8"),
			InitIndicator:           boolPtr(true),
			FinalIndicator:          boolPtr(true),
		}},
		{"MACVerifyResponse", &payloads.MACVerifyResponsePayload{
			UniqueIdentifier:  "key-mac-verify",
			ValidityIndicator: kmip.ValidityIndicatorValid,
		}},

		// Check
		{"CheckRequest", &payloads.CheckRequestPayload{
			UniqueIdentifier:       "key-check",
			UsageLimitsCount:       int64Ptr(1000),
			CryptographicUsageMask: kmip.CryptographicUsageEncrypt,
			LeaseTime:              durationPtr(24 * time.Hour),
		}},
		{"CheckResponse", &payloads.CheckResponsePayload{
			UniqueIdentifier: "key-check",
		}},

		// DeriveKey
		{"DeriveKeyRequest", &payloads.DeriveKeyRequestPayload{
			ObjectType:       kmip.ObjectTypeSymmetricKey,
			UniqueIdentifier: []string{"base-key-1"},
			DerivationMethod: kmip.DerivationMethodPBKDF2,
			DerivationParameters: kmip.DerivationParameters{
				CryptographicParameters: &kmip.CryptographicParameters{HashingAlgorithm: kmip.HashingAlgorithmSHA_256},
				DerivationData:          []byte("password"),
				Salt:                    []byte("salt"),
				IterationCount:          1000,
			},
			TemplateAttribute: *newTemplateAttr(),
		}},
		{"DeriveKeyResponse", &payloads.DeriveKeyResponsePayload{
			UniqueIdentifier: "derived-key-1",
		}},

		// RNGRetrieve
		{"RNGRetrieveRequest", &payloads.RNGRetrieveRequestPayload{
			DataLength: 32,
		}},
		{"RNGRetrieveResponse", &payloads.RNGRetrieveResponsePayload{
			Data: []byte("random-data-32-bytes-long!!!!"),
		}},

		// RNGSeed - not implemented

		// Locate
		{"LocateRequest", &payloads.LocateRequestPayload{
			MaximumItems:      10,
			OffsetItems:       5,
			StorageStatusMask: kmip.StorageStatusOnlineStorage,
			ObjectGroupMember: kmip.ObjectGroupMemberFresh,
			Attribute: []kmip.Attribute{
				{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeSymmetricKey},
			},
		}},
		{"LocateResponse", &payloads.LocateResponsePayload{
			LocatedItems:     int32Ptr(3),
			UniqueIdentifier: []string{"id-1", "id-2", "id-3"},
		}},

		// Query
		{"QueryRequest", &payloads.QueryRequestPayload{
			QueryFunction: []kmip.QueryFunction{kmip.QueryFunctionOperations, kmip.QueryFunctionObjects},
		}},
		{"QueryResponse", &payloads.QueryResponsePayload{
			Operations:           []kmip.Operation{kmip.OperationCreate, kmip.OperationGet},
			ObjectType:           []kmip.ObjectType{kmip.ObjectTypeSymmetricKey},
			VendorIdentification: "test-vendor",
			// ServerInformation intentionally omitted — vendor-specific opaque ttlv.Value
			ApplicationNamespace: []string{"ns1"},
			ExtensionInformation: []kmip.ExtensionInformation{{ExtensionName: "ext1"}},
			AttestationType:      []kmip.AttestationType{kmip.AttestationTypeTCGIntegrityReport},
			RNGParameters:        []kmip.RNGParameters{{RNGAlgorithm: kmip.RNGAlgorithmUnspecified}},
			ProfileInformation:   []kmip.ProfileInformation{{ProfileName: kmip.ProfileNameBaselineServerBasicKMIPV1_2}},
			ValidationInformation: []kmip.ValidationInformation{{
				ValidationAuthorityType: kmip.ValidationAuthorityTypeUnspecified,
				ValidationVersionMajor:  1,
				ValidationType:          kmip.ValidationTypeUnspecified,
			}},
			CapabilityInformation:    []kmip.CapabilityInformation{{StreamingCapability: boolPtr(true)}},
			ClientRegistrationMethod: []kmip.ClientRegistrationMethod{kmip.ClientRegistrationMethodClientGenerated},
		}},

		// DiscoverVersions
		{"DiscoverVersionsRequest", &payloads.DiscoverVersionsRequestPayload{
			ProtocolVersion: []kmip.ProtocolVersion{
				{ProtocolVersionMajor: 1, ProtocolVersionMinor: 4},
				{ProtocolVersionMajor: 1, ProtocolVersionMinor: 3},
			},
		}},
		{"DiscoverVersionsResponse", &payloads.DiscoverVersionsResponsePayload{
			ProtocolVersion: []kmip.ProtocolVersion{
				{ProtocolVersionMajor: 1, ProtocolVersionMinor: 4},
			},
		}},

		// Activate
		{"ActivateRequest", &payloads.ActivateRequestPayload{UniqueIdentifier: "obj-activate"}},
		{"ActivateResponse", &payloads.ActivateResponsePayload{UniqueIdentifier: "obj-activate"}},

		// Revoke
		{"RevokeRequest", &payloads.RevokeRequestPayload{
			UniqueIdentifier: "obj-revoke",
			RevocationReason: kmip.RevocationReason{
				RevocationReasonCode: kmip.RevocationReasonCodeCessationOfOperation,
				RevocationMessage:    "key retired",
			},
			CompromiseOccurrenceDate: &compromiseDate,
		}},
		{"RevokeResponse", &payloads.RevokeResponsePayload{UniqueIdentifier: "obj-revoke"}},

		// Destroy
		{"DestroyRequest", &payloads.DestroyRequestPayload{UniqueIdentifier: "obj-destroy"}},
		{"DestroyResponse", &payloads.DestroyResponsePayload{UniqueIdentifier: "obj-destroy"}},

		// Archive / Recover
		{"ArchiveRequest", &payloads.ArchiveRequestPayload{UniqueIdentifier: "obj-archive"}},
		{"ArchiveResponse", &payloads.ArchiveResponsePayload{UniqueIdentifier: "obj-archive"}},
		{"RecoverRequest", &payloads.RecoverRequestPayload{UniqueIdentifier: "obj-recover"}},
		{"RecoverResponse", &payloads.RecoverResponsePayload{UniqueIdentifier: "obj-recover"}},

		// GetAttributes
		{"GetAttributesRequest", &payloads.GetAttributesRequestPayload{
			UniqueIdentifier: "obj-attrs",
			AttributeName:    []kmip.AttributeName{kmip.AttributeNameName, kmip.AttributeNameObjectType},
		}},
		{"GetAttributesResponse", &payloads.GetAttributesResponsePayload{
			UniqueIdentifier: "obj-attrs",
			Attribute: []kmip.Attribute{
				{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "mykey", NameType: kmip.NameTypeUninterpretedTextString}},
			},
		}},

		// GetAttributeList
		{"GetAttributeListRequest", &payloads.GetAttributeListRequestPayload{UniqueIdentifier: "obj-attrlist"}},
		{"GetAttributeListResponse", &payloads.GetAttributeListResponsePayload{
			UniqueIdentifier: "obj-attrlist",
			AttributeName:    []kmip.AttributeName{kmip.AttributeNameName, kmip.AttributeNameObjectType, kmip.AttributeNameState},
		}},

		// AddAttribute
		{"AddAttributeRequest", &payloads.AddAttributeRequestPayload{
			UniqueIdentifier: "obj-addattr",
			Attribute:        kmip.Attribute{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "alias", NameType: kmip.NameTypeUninterpretedTextString}},
		}},
		{"AddAttributeResponse", &payloads.AddAttributeResponsePayload{
			UniqueIdentifier: "obj-addattr",
			Attribute:        kmip.Attribute{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "alias", NameType: kmip.NameTypeUninterpretedTextString}},
		}},

		// ModifyAttribute
		{"ModifyAttributeRequest", &payloads.ModifyAttributeRequestPayload{
			UniqueIdentifier: "obj-modattr",
			Attribute:        kmip.Attribute{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "renamed", NameType: kmip.NameTypeUninterpretedTextString}},
		}},
		{"ModifyAttributeResponse", &payloads.ModifyAttributeResponsePayload{
			UniqueIdentifier: "obj-modattr",
			Attribute:        kmip.Attribute{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "renamed", NameType: kmip.NameTypeUninterpretedTextString}},
		}},

		// DeleteAttribute
		{"DeleteAttributeRequest", &payloads.DeleteAttributeRequestPayload{
			UniqueIdentifier: "obj-delattr",
			AttributeName:    kmip.AttributeNameName,
			AttributeIndex:   int32Ptr(0),
		}},
		{"DeleteAttributeResponse", &payloads.DeleteAttributeResponsePayload{
			UniqueIdentifier: "obj-delattr",
			Attribute:        kmip.Attribute{AttributeName: kmip.AttributeNameName, AttributeValue: kmip.Name{NameValue: "deleted", NameType: kmip.NameTypeUninterpretedTextString}},
		}},

		// ObtainLease
		{"ObtainLeaseRequest", &payloads.ObtainLeaseRequestPayload{UniqueIdentifier: "obj-lease"}},
		{"ObtainLeaseResponse", &payloads.ObtainLeaseResponsePayload{
			UniqueIdentifier: "obj-lease",
			LeaseTime:        3600 * time.Second,
			LastChangeDate:   time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC),
		}},

		// GetUsageAllocation
		{"GetUsageAllocationRequest", &payloads.GetUsageAllocationRequestPayload{
			UniqueIdentifier: "obj-usage",
			UsageLimitsCount: 1000,
		}},
		{"GetUsageAllocationResponse", &payloads.GetUsageAllocationResponsePayload{UniqueIdentifier: "obj-usage"}},

		// Rekey
		{"RekeyRequest", &payloads.RekeyRequestPayload{
			UniqueIdentifier:  "key-rekey",
			Offset:            durationPtr(24 * time.Hour),
			TemplateAttribute: newTemplateAttr(),
		}},
		{"RekeyResponse", &payloads.RekeyResponsePayload{
			UniqueIdentifier:  "key-rekey-new",
			TemplateAttribute: newTemplateAttr(),
		}},

		// RekeyKeyPair
		{"RekeyKeyPairRequest", &payloads.RekeyKeyPairRequestPayload{
			PrivateKeyUniqueIdentifier:  "priv-rekey",
			Offset:                      durationPtr(48 * time.Hour),
			CommonTemplateAttribute:     newTemplateAttr(),
			PrivateKeyTemplateAttribute: newTemplateAttr(),
			PublicKeyTemplateAttribute:  newTemplateAttr(),
		}},
		{"RekeyKeyPairResponse", &payloads.RekeyKeyPairResponsePayload{
			PrivateKeyUniqueIdentifier:  "priv-rekey-new",
			PublicKeyUniqueIdentifier:   "pub-rekey-new",
			PrivateKeyTemplateAttribute: newTemplateAttr(),
			PublicKeyTemplateAttribute:  newTemplateAttr(),
		}},

		// Get
		{"GetRequest", &payloads.GetRequestPayload{
			UniqueIdentifier:   "obj-get",
			KeyFormatType:      kmip.KeyFormatTypeRaw,
			KeyWrapType:        kmip.AsRegistered,
			KeyCompressionType: kmip.KeyCompressionTypeECPublicKeyTypeX9_62CompressedPrime,
			KeyWrappingSpecification: &kmip.KeyWrappingSpecification{
				WrappingMethod: kmip.WrappingMethodMACSignThenEncrypt,
			},
		}},
		{"GetResponse", &payloads.GetResponsePayload{
			ObjectType:       kmip.ObjectTypeSecretData,
			UniqueIdentifier: "obj-get",
			Object:           newSecretData(),
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tag := kmip.TagRequestPayload
			if strings.HasSuffix(tt.name, "Response") {
				tag = kmip.TagResponsePayload
			}

			enc := ttlv.NewTTLVEncoder()
			enc.TagAny(tag, tt.payload)

			decoded := reflect.New(reflect.TypeOf(tt.payload).Elem()).Interface()
			dec, err := ttlv.NewTTLVDecoder(enc.Bytes())
			require.NoError(t, err)
			err = dec.TagAny(tag, decoded)
			require.NoError(t, err)

			normalizeTimesToUTC(reflect.ValueOf(decoded))
			require.EqualValues(t, tt.payload, decoded)
		})
	}
}

func TestPayloads_Encode_Decode_Versioned(t *testing.T) {
	secret := []byte("foobar")
	secretData := &kmip.SecretData{
		SecretDataType: kmip.SecretDataTypePassword,
		KeyBlock: kmip.KeyBlock{
			KeyFormatType: kmip.KeyFormatTypeRaw,
			KeyValue:      &kmip.KeyValue{Plain: &kmip.PlainKeyValue{KeyMaterial: kmip.KeyMaterial{Bytes: &secret}}},
		},
	}
	templateAttr := kmip.TemplateAttribute{
		Attribute: []kmip.Attribute{{AttributeName: kmip.AttributeNameCryptographicLength, AttributeValue: int32(256)}},
	}
	attrs := &kmip.Attributes{Attribute: templateAttr.Attribute}
	masks := &kmip.ProtectionStorageMasks{ProtectionStorageMask: []kmip.ProtectionStorageMask{kmip.ProtectionStorageHardware}}

	tests := []struct {
		name    string
		version kmip.ProtocolVersion
		// payload is encoded with the given version, and want is the expected decoded payload.
		payload, want any
	}{
		// KMIP 2.0 fields are not encoded in KMIP 1.x.
		{"CreateRequest", kmip.V1_4,
			&payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey, TemplateAttribute: templateAttr, Attributes: attrs, ProtectionStorageMasks: masks},
			&payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey, TemplateAttribute: templateAttr},
		},
		{"RegisterRequest", kmip.V1_4,
			&payloads.RegisterRequestPayload{ObjectType: kmip.ObjectTypeSecretData, TemplateAttribute: templateAttr, Attributes: attrs, Object: secretData, ProtectionStorageMasks: masks},
			&payloads.RegisterRequestPayload{ObjectType: kmip.ObjectTypeSecretData, TemplateAttribute: templateAttr, Object: secretData},
		},

		// KMIP 1.x fields are not encoded in KMIP 2.0.
		{"CreateRequest", kmip.V2_0,
			&payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey, TemplateAttribute: templateAttr, Attributes: attrs, ProtectionStorageMasks: masks},
			&payloads.CreateRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey, Attributes: attrs, ProtectionStorageMasks: masks},
		},
		{"CreateResponse", kmip.V2_0,
			&payloads.CreateResponsePayload{ObjectType: kmip.ObjectTypeSymmetricKey, UniqueIdentifier: "foo", Attributes: &templateAttr},
			&payloads.CreateResponsePayload{ObjectType: kmip.ObjectTypeSymmetricKey, UniqueIdentifier: "foo"},
		},
		{"RegisterRequest", kmip.V2_0,
			&payloads.RegisterRequestPayload{ObjectType: kmip.ObjectTypeSecretData, TemplateAttribute: templateAttr, Attributes: attrs, Object: secretData, ProtectionStorageMasks: masks},
			&payloads.RegisterRequestPayload{ObjectType: kmip.ObjectTypeSecretData, Attributes: attrs, Object: secretData, ProtectionStorageMasks: masks},
		},
		{"RegisterResponse", kmip.V2_0,
			&payloads.RegisterResponsePayload{UniqueIdentifier: "foo", TemplateAttribute: &templateAttr},
			&payloads.RegisterResponsePayload{UniqueIdentifier: "foo"},
		},
		{"RekeyRequest", kmip.V2_0,
			&payloads.RekeyRequestPayload{UniqueIdentifier: "foo", TemplateAttribute: &templateAttr, Attributes: attrs, ProtectionStorageMasks: masks},
			&payloads.RekeyRequestPayload{UniqueIdentifier: "foo", Attributes: attrs, ProtectionStorageMasks: masks},
		},
		{"RekeyResponse", kmip.V2_0,
			&payloads.RekeyResponsePayload{UniqueIdentifier: "foo", TemplateAttribute: &templateAttr},
			&payloads.RekeyResponsePayload{UniqueIdentifier: "foo"},
		},
		{"DeriveKeyRequest", kmip.V2_0,
			&payloads.DeriveKeyRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey, UniqueIdentifier: []string{"foo"}, DerivationMethod: kmip.DerivationMethodHASH, TemplateAttribute: templateAttr, Attributes: attrs},
			&payloads.DeriveKeyRequestPayload{ObjectType: kmip.ObjectTypeSymmetricKey, UniqueIdentifier: []string{"foo"}, DerivationMethod: kmip.DerivationMethodHASH, Attributes: attrs},
		},
		{"DeriveKeyResponse", kmip.V2_0,
			&payloads.DeriveKeyResponsePayload{UniqueIdentifier: "foo", TemplateAttribute: &templateAttr},
			&payloads.DeriveKeyResponsePayload{UniqueIdentifier: "foo"},
		},
		{"CreateKeyPairRequest", kmip.V1_4,
			&payloads.CreateKeyPairRequestPayload{
				CommonTemplateAttribute: &templateAttr, PrivateKeyTemplateAttribute: &templateAttr, PublicKeyTemplateAttribute: &templateAttr,
				CommonAttributes: attrs, PrivateKeyAttributes: attrs, PublicKeyAttributes: attrs,
				CommonProtectionStorageMasks: masks, PrivateProtectionStorageMasks: masks, PublicProtectionStorageMasks: masks,
			},
			&payloads.CreateKeyPairRequestPayload{CommonTemplateAttribute: &templateAttr, PrivateKeyTemplateAttribute: &templateAttr, PublicKeyTemplateAttribute: &templateAttr},
		},
		{"CreateKeyPairRequest", kmip.V2_0,
			&payloads.CreateKeyPairRequestPayload{
				CommonTemplateAttribute: &templateAttr, PrivateKeyTemplateAttribute: &templateAttr, PublicKeyTemplateAttribute: &templateAttr,
				CommonAttributes: attrs, PrivateKeyAttributes: attrs, PublicKeyAttributes: attrs,
				CommonProtectionStorageMasks: masks, PrivateProtectionStorageMasks: masks, PublicProtectionStorageMasks: masks,
			},
			&payloads.CreateKeyPairRequestPayload{
				CommonAttributes: attrs, PrivateKeyAttributes: attrs, PublicKeyAttributes: attrs,
				CommonProtectionStorageMasks: masks, PrivateProtectionStorageMasks: masks, PublicProtectionStorageMasks: masks,
			},
		},
		{"CreateKeyPairResponse", kmip.V2_0,
			&payloads.CreateKeyPairResponsePayload{PrivateKeyUniqueIdentifier: "priv", PublicKeyUniqueIdentifier: "pub", PrivateKeyTemplateAttribute: &templateAttr, PublicKeyTemplateAttribute: &templateAttr},
			&payloads.CreateKeyPairResponsePayload{PrivateKeyUniqueIdentifier: "priv", PublicKeyUniqueIdentifier: "pub"},
		},
		{"RekeyKeyPairRequest", kmip.V2_0,
			&payloads.RekeyKeyPairRequestPayload{
				PrivateKeyUniqueIdentifier: "priv",
				CommonTemplateAttribute:    &templateAttr, PrivateKeyTemplateAttribute: &templateAttr, PublicKeyTemplateAttribute: &templateAttr,
				CommonAttributes: attrs, PrivateKeyAttributes: attrs, PublicKeyAttributes: attrs,
				CommonProtectionStorageMasks: masks, PrivateProtectionStorageMasks: masks, PublicProtectionStorageMasks: masks,
			},
			&payloads.RekeyKeyPairRequestPayload{
				PrivateKeyUniqueIdentifier: "priv",
				CommonAttributes:           attrs, PrivateKeyAttributes: attrs, PublicKeyAttributes: attrs,
				CommonProtectionStorageMasks: masks, PrivateProtectionStorageMasks: masks, PublicProtectionStorageMasks: masks,
			},
		},
		{"AddAttributeRequest", kmip.V1_4,
			&payloads.AddAttributeRequestPayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute[0], NewAttribute: attrs},
			&payloads.AddAttributeRequestPayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute[0]},
		},
		{"AddAttributeRequest", kmip.V2_0,
			&payloads.AddAttributeRequestPayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute[0], NewAttribute: attrs},
			&payloads.AddAttributeRequestPayload{UniqueIdentifier: "foo", NewAttribute: attrs},
		},
		{"AddAttributeResponse", kmip.V2_0,
			&payloads.AddAttributeResponsePayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute[0]},
			&payloads.AddAttributeResponsePayload{UniqueIdentifier: "foo"},
		},
		{"ModifyAttributeRequest", kmip.V2_0,
			&payloads.ModifyAttributeRequestPayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute[0], CurrentAttribute: attrs, NewAttribute: attrs},
			&payloads.ModifyAttributeRequestPayload{UniqueIdentifier: "foo", CurrentAttribute: attrs, NewAttribute: attrs},
		},
		{"ModifyAttributeResponse", kmip.V2_0,
			&payloads.ModifyAttributeResponsePayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute[0]},
			&payloads.ModifyAttributeResponsePayload{UniqueIdentifier: "foo"},
		},
		{"DeleteAttributeRequest", kmip.V1_4,
			&payloads.DeleteAttributeRequestPayload{UniqueIdentifier: "foo", AttributeName: kmip.AttributeNameCryptographicLength, CurrentAttribute: attrs, AttributeReference: &kmip.AttributeReference{Tag: kmip.TagCryptographicLength}},
			&payloads.DeleteAttributeRequestPayload{UniqueIdentifier: "foo", AttributeName: kmip.AttributeNameCryptographicLength},
		},
		{"DeleteAttributeRequest", kmip.V2_0,
			&payloads.DeleteAttributeRequestPayload{UniqueIdentifier: "foo", AttributeName: kmip.AttributeNameCryptographicLength, CurrentAttribute: attrs, AttributeReference: &kmip.AttributeReference{Tag: kmip.TagCryptographicLength}},
			&payloads.DeleteAttributeRequestPayload{UniqueIdentifier: "foo", CurrentAttribute: attrs, AttributeReference: &kmip.AttributeReference{Tag: kmip.TagCryptographicLength}},
		},
		{"DeleteAttributeResponse", kmip.V2_0,
			&payloads.DeleteAttributeResponsePayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute[0]},
			&payloads.DeleteAttributeResponsePayload{UniqueIdentifier: "foo"},
		},
		{"GetAttributesRequest", kmip.V2_0,
			&payloads.GetAttributesRequestPayload{
				UniqueIdentifier:   "foo",
				AttributeName:      []kmip.AttributeName{kmip.AttributeNameCryptographicLength},
				AttributeReference: []kmip.AttributeReference{{Tag: kmip.TagCryptographicLength}, {VendorIdentification: "x", AttributeName: "bar"}},
			},
			&payloads.GetAttributesRequestPayload{
				UniqueIdentifier:   "foo",
				AttributeReference: []kmip.AttributeReference{{Tag: kmip.TagCryptographicLength}, {VendorIdentification: "x", AttributeName: "bar"}},
			},
		},
		{"GetAttributesResponse", kmip.V2_0,
			&payloads.GetAttributesResponsePayload{UniqueIdentifier: "foo", Attribute: templateAttr.Attribute, Attributes: attrs},
			&payloads.GetAttributesResponsePayload{UniqueIdentifier: "foo", Attributes: attrs},
		},
		{"GetAttributeListResponse", kmip.V2_0,
			&payloads.GetAttributeListResponsePayload{
				UniqueIdentifier:   "foo",
				AttributeName:      []kmip.AttributeName{kmip.AttributeNameCryptographicLength},
				AttributeReference: []kmip.AttributeReference{{Tag: kmip.TagCryptographicLength}},
			},
			&payloads.GetAttributeListResponsePayload{UniqueIdentifier: "foo", AttributeReference: []kmip.AttributeReference{{Tag: kmip.TagCryptographicLength}}},
		},
		{"LocateRequest", kmip.V1_4,
			&payloads.LocateRequestPayload{MaximumItems: 1, Attribute: templateAttr.Attribute, Attributes: attrs},
			&payloads.LocateRequestPayload{MaximumItems: 1, Attribute: templateAttr.Attribute},
		},
		{"LocateRequest", kmip.V2_0,
			&payloads.LocateRequestPayload{MaximumItems: 1, Attribute: templateAttr.Attribute, Attributes: attrs},
			&payloads.LocateRequestPayload{MaximumItems: 1, Attributes: attrs},
		},
		{"ImportRequest", kmip.V1_4,
			&payloads.ImportRequestPayload{
				UniqueIdentifier: "foo", ObjectType: kmip.ObjectTypeSecretData, ReplaceExisting: true,
				Attribute:  []kmip.Attribute{{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeSecretData}},
				Attributes: attrs, Object: secretData,
			},
			&payloads.ImportRequestPayload{
				UniqueIdentifier: "foo", ReplaceExisting: true,
				Attribute: []kmip.Attribute{{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeSecretData}},
				Object:    secretData,
			},
		},
		{"ImportRequest", kmip.V2_0,
			&payloads.ImportRequestPayload{
				UniqueIdentifier: "foo", ObjectType: kmip.ObjectTypeSecretData, ReplaceExisting: true,
				Attribute:  []kmip.Attribute{{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeSecretData}},
				Attributes: attrs, Object: secretData,
			},
			&payloads.ImportRequestPayload{
				UniqueIdentifier: "foo", ObjectType: kmip.ObjectTypeSecretData, ReplaceExisting: true,
				Attributes: attrs, Object: secretData,
			},
		},
		{"ExportResponse", kmip.V1_4,
			&payloads.ExportResponsePayload{ObjectType: kmip.ObjectTypeSecretData, UniqueIdentifier: "foo", Attribute: templateAttr.Attribute, Attributes: attrs, Object: secretData},
			&payloads.ExportResponsePayload{ObjectType: kmip.ObjectTypeSecretData, UniqueIdentifier: "foo", Attribute: templateAttr.Attribute, Object: secretData},
		},
		{"ExportResponse", kmip.V2_0,
			&payloads.ExportResponsePayload{ObjectType: kmip.ObjectTypeSecretData, UniqueIdentifier: "foo", Attribute: templateAttr.Attribute, Attributes: attrs, Object: secretData},
			&payloads.ExportResponsePayload{ObjectType: kmip.ObjectTypeSecretData, UniqueIdentifier: "foo", Attributes: attrs, Object: secretData},
		},
		{"QueryResponse", kmip.V1_4,
			&payloads.QueryResponsePayload{
				ExtensionInformation:   []kmip.ExtensionInformation{{ExtensionName: "ext", ExtensionType: 7, ExtensionTypeV2: kmip.ItemTypeTextString, ExtensionDescription: "desc"}},
				ProfileInformation:     []kmip.ProfileInformation{{ProfileName: kmip.ProfileNameBaselineServerBasicKMIPV1_2, ProfileVersion: &kmip.ProfileVersion{ProfileVersionMajor: 1}}},
				CapabilityInformation:  []kmip.CapabilityInformation{{QuantumSafeCapability: new(true)}},
				DefaultsInformation:    &kmip.DefaultsInformation{ObjectDefaults: []kmip.ObjectDefaults{{ObjectType: kmip.ObjectTypeSymmetricKey, Attributes: *attrs}}},
				ProtectionStorageMasks: masks,
			},
			&payloads.QueryResponsePayload{
				ExtensionInformation:  []kmip.ExtensionInformation{{ExtensionName: "ext", ExtensionType: 7}},
				ProfileInformation:    []kmip.ProfileInformation{{ProfileName: kmip.ProfileNameBaselineServerBasicKMIPV1_2}},
				CapabilityInformation: []kmip.CapabilityInformation{{}},
			},
		},
		{"QueryResponse", kmip.V2_0,
			&payloads.QueryResponsePayload{
				ExtensionInformation:   []kmip.ExtensionInformation{{ExtensionName: "ext", ExtensionType: 7, ExtensionTypeV2: kmip.ItemTypeTextString, ExtensionDescription: "desc"}},
				ProfileInformation:     []kmip.ProfileInformation{{ProfileName: kmip.ProfileNameBaselineServerBasicKMIPV1_2, ProfileVersion: &kmip.ProfileVersion{ProfileVersionMajor: 1}}},
				CapabilityInformation:  []kmip.CapabilityInformation{{QuantumSafeCapability: new(true)}},
				DefaultsInformation:    &kmip.DefaultsInformation{ObjectDefaults: []kmip.ObjectDefaults{{ObjectType: kmip.ObjectTypeSymmetricKey, Attributes: *attrs}}},
				ProtectionStorageMasks: masks,
			},
			&payloads.QueryResponsePayload{
				ExtensionInformation:   []kmip.ExtensionInformation{{ExtensionName: "ext", ExtensionTypeV2: kmip.ItemTypeTextString, ExtensionDescription: "desc"}},
				ProfileInformation:     []kmip.ProfileInformation{{ProfileName: kmip.ProfileNameBaselineServerBasicKMIPV1_2, ProfileVersion: &kmip.ProfileVersion{ProfileVersionMajor: 1}}},
				CapabilityInformation:  []kmip.CapabilityInformation{{QuantumSafeCapability: new(true)}},
				DefaultsInformation:    &kmip.DefaultsInformation{ObjectDefaults: []kmip.ObjectDefaults{{ObjectType: kmip.ObjectTypeSymmetricKey, Attributes: *attrs}}},
				ProtectionStorageMasks: masks,
			},
		},
		{"RekeyKeyPairResponse", kmip.V2_0,
			&payloads.RekeyKeyPairResponsePayload{PrivateKeyUniqueIdentifier: "priv", PublicKeyUniqueIdentifier: "pub", PrivateKeyTemplateAttribute: &templateAttr, PublicKeyTemplateAttribute: &templateAttr},
			&payloads.RekeyKeyPairResponsePayload{PrivateKeyUniqueIdentifier: "priv", PublicKeyUniqueIdentifier: "pub"},
		},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/v%d.%d", tt.name, tt.version.ProtocolVersionMajor, tt.version.ProtocolVersionMinor), func(t *testing.T) {
			tag := kmip.TagRequestPayload
			if strings.HasSuffix(tt.name, "Response") {
				tag = kmip.TagResponsePayload
			}

			enc := ttlv.NewTTLVEncoder()
			enc.SetVersion(tt.version)
			enc.TagAny(tag, tt.payload)

			decoded := reflect.New(reflect.TypeOf(tt.payload).Elem()).Interface()
			dec, err := ttlv.NewTTLVDecoder(enc.Bytes())
			require.NoError(t, err)
			dec.SetVersion(tt.version)
			err = dec.TagAny(tag, decoded)
			require.NoError(t, err)
			require.EqualValues(t, tt.want, decoded)
		})
	}
}

// TestPayloads_DecodeReused checks that nothing is kept from the previous decoding when a payload is reused.
func TestPayloads_DecodeReused(t *testing.T) {
	object := &kmip.OpaqueObject{OpaqueDataType: 0x80000001, OpaqueDataValue: []byte{1}}
	attrs := []kmip.Attribute{{AttributeName: kmip.AttributeNameObjectType, AttributeValue: kmip.ObjectTypeOpaqueObject}}
	attrsV2 := &kmip.Attributes{Attribute: attrs}
	masks := &kmip.ProtectionStorageMasks{ProtectionStorageMask: []kmip.ProtectionStorageMask{kmip.ProtectionStorageHardware}}

	for _, tc := range []struct {
		name string
		// full has all the fields, and minimal only the required ones.
		full, minimal any
	}{
		{"Register",
			&payloads.RegisterRequestPayload{ObjectType: kmip.ObjectTypeOpaqueObject, TemplateAttribute: kmip.TemplateAttribute{Attribute: attrs},
				Attributes: attrsV2, Object: object, ProtectionStorageMasks: masks},
			&payloads.RegisterRequestPayload{ObjectType: kmip.ObjectTypeOpaqueObject, Object: object}},
		{"Import",
			&payloads.ImportRequestPayload{UniqueIdentifier: "full", ObjectType: kmip.ObjectTypeOpaqueObject, ReplaceExisting: true,
				KeyWrapType: kmip.AsRegistered, Attribute: attrs, Attributes: attrsV2, Object: object},
			&payloads.ImportRequestPayload{UniqueIdentifier: "minimal", ObjectType: kmip.ObjectTypeOpaqueObject, Attribute: attrs, Object: object}},
		{"Export",
			&payloads.ExportResponsePayload{ObjectType: kmip.ObjectTypeOpaqueObject, UniqueIdentifier: "full", Attribute: attrs, Attributes: attrsV2, Object: object},
			&payloads.ExportResponsePayload{ObjectType: kmip.ObjectTypeOpaqueObject, UniqueIdentifier: "minimal", Object: object}},
	} {
		for _, first := range []kmip.ProtocolVersion{kmip.V1_4, kmip.V2_0} {
			for _, second := range []kmip.ProtocolVersion{kmip.V1_4, kmip.V2_0} {
				t.Run(fmt.Sprintf("%s/%s then %s", tc.name, first, second), func(t *testing.T) {
					decode := func(version kmip.ProtocolVersion, payload, dst any) {
						enc := ttlv.NewTTLVEncoder()
						enc.SetVersion(version)
						enc.TagAny(kmip.TagRequestPayload, payload)
						dec, err := ttlv.NewTTLVDecoder(enc.Bytes())
						require.NoError(t, err)
						dec.SetVersion(version)
						require.NoError(t, dec.TagAny(kmip.TagRequestPayload, dst))
					}
					newPayload := func() any { return reflect.New(reflect.TypeOf(tc.full).Elem()).Interface() }

					want := newPayload()
					decode(second, tc.minimal, want)
					got := newPayload()
					decode(first, tc.full, got)
					decode(second, tc.minimal, got)
					require.Equal(t, want, got)
				})
			}
		}
	}

	t.Run("Import without object type", func(t *testing.T) {
		// The object type of the previous request must not be used to decode the object.
		pl := payloads.ImportRequestPayload{ObjectType: kmip.ObjectTypeOpaqueObject}
		enc := ttlv.NewTTLVEncoder()
		enc.SetVersion(kmip.V2_0)
		enc.TagAny(kmip.TagRequestPayload, &payloads.ImportRequestPayload{UniqueIdentifier: "id", Object: object})
		dec, err := ttlv.NewTTLVDecoder(enc.Bytes())
		require.NoError(t, err)
		dec.SetVersion(kmip.V2_0)
		require.Error(t, dec.TagAny(kmip.TagRequestPayload, &pl))
	})
}

// TestPayloads_AttributesWithoutVersion checks that the payloads with their own decoder are decoded without protocol
// version, with the KMIP 1.x attributes, the KMIP 2.0 ones, or both.
func TestPayloads_AttributesWithoutVersion(t *testing.T) {
	object := &kmip.OpaqueObject{OpaqueDataType: 0x80000001, OpaqueDataValue: []byte{1}}
	objectType := kmip.ObjectTypeOpaqueObject
	attrs := []kmip.Attribute{{AttributeName: kmip.AttributeNameObjectType, AttributeValue: objectType}}
	attrsV2 := &kmip.Attributes{Attribute: attrs}

	for name, want := range map[string]any{
		"Register 1.x":  &payloads.RegisterRequestPayload{ObjectType: objectType, TemplateAttribute: kmip.TemplateAttribute{Attribute: attrs}, Object: object},
		"Register 2.0":  &payloads.RegisterRequestPayload{ObjectType: objectType, Attributes: attrsV2, Object: object},
		"Register both": &payloads.RegisterRequestPayload{ObjectType: objectType, TemplateAttribute: kmip.TemplateAttribute{Attribute: attrs}, Attributes: attrsV2, Object: object},
		"Import 1.x":    &payloads.ImportRequestPayload{UniqueIdentifier: "id", Attribute: attrs, Object: object},
		"Import 2.0":    &payloads.ImportRequestPayload{UniqueIdentifier: "id", ObjectType: objectType, Attributes: attrsV2, Object: object},
		"Import both":   &payloads.ImportRequestPayload{UniqueIdentifier: "id", ObjectType: objectType, Attribute: attrs, Attributes: attrsV2, Object: object},
		"Export 1.x":    &payloads.ExportResponsePayload{UniqueIdentifier: "id", ObjectType: objectType, Attribute: attrs, Object: object},
		"Export 2.0":    &payloads.ExportResponsePayload{UniqueIdentifier: "id", ObjectType: objectType, Attributes: attrsV2, Object: object},
		"Export both":   &payloads.ExportResponsePayload{UniqueIdentifier: "id", ObjectType: objectType, Attribute: attrs, Attributes: attrsV2, Object: object},
	} {
		t.Run(name, func(t *testing.T) {
			enc := ttlv.NewTTLVEncoder()
			enc.TagAny(kmip.TagRequestPayload, want)
			dec, err := ttlv.NewTTLVDecoder(enc.Bytes())
			require.NoError(t, err)
			got := reflect.New(reflect.TypeOf(want).Elem()).Interface()
			require.NoError(t, dec.TagAny(kmip.TagRequestPayload, got))
			require.Equal(t, want, got)
		})
	}

	// A Register request encoded with KMIP 2.0 has no Template Attribute: it can be decoded without version,
	// but not with KMIP 1.4, where the Template Attribute is required.
	t.Run("Register without Template Attribute", func(t *testing.T) {
		want := &payloads.RegisterRequestPayload{ObjectType: objectType, Attributes: attrsV2, Object: object}
		enc := ttlv.NewTTLVEncoder()
		enc.SetVersion(kmip.V2_0)
		enc.TagAny(kmip.TagRequestPayload, want)

		dec, err := ttlv.NewTTLVDecoder(enc.Bytes())
		require.NoError(t, err)
		got := &payloads.RegisterRequestPayload{}
		require.NoError(t, dec.TagAny(kmip.TagRequestPayload, got))
		require.Equal(t, want, got)

		dec, err = ttlv.NewTTLVDecoder(enc.Bytes())
		require.NoError(t, err)
		dec.SetVersion(kmip.V1_4)
		require.Error(t, dec.TagAny(kmip.TagRequestPayload, &payloads.RegisterRequestPayload{}))
	})
}

// TestVerifyResponses_DecodeWithoutValidityIndicator checks that the Validity Indicator is required in KMIP 1.x, and
// optional in KMIP 2.0.
func TestVerifyResponses_DecodeWithoutValidityIndicator(t *testing.T) {
	data := ttlv.MarshalTTLV(ttlv.Value{Tag: kmip.TagResponsePayload, Value: ttlv.Struct{{Tag: kmip.TagUniqueIdentifier, Value: "id"}}})
	for _, version := range []kmip.ProtocolVersion{kmip.V1_2, kmip.V1_4, kmip.V2_0} {
		for _, payload := range []any{&payloads.MACVerifyResponsePayload{}, &payloads.SignatureVerifyResponsePayload{}} {
			t.Run(fmt.Sprintf("%s/%T", version, payload), func(t *testing.T) {
				dec, err := ttlv.NewTTLVDecoder(data)
				require.NoError(t, err)
				dec.SetVersion(version)
				err = dec.TagAny(kmip.TagResponsePayload, payload)
				if version == kmip.V2_0 {
					require.NoError(t, err)
				} else {
					require.Error(t, err)
				}
			})
		}
	}
}

// TestVerifyResponses_Encode checks the fields written by the verification responses: the Validity Indicator is
// always written in KMIP 1.x, and only if it's set in KMIP 2.0.
func TestVerifyResponses_Encode(t *testing.T) {
	id := ttlv.Value{Tag: kmip.TagUniqueIdentifier, Value: "id"}
	indicator := func(v kmip.ValidityIndicator) ttlv.Value {
		return ttlv.Value{Tag: kmip.TagValidityIndicator, Value: ttlv.Enum(v)}
	}
	data := ttlv.Value{Tag: kmip.TagData, Value: []byte{1}}
	correlation := ttlv.Value{Tag: kmip.TagCorrelationValue, Value: []byte{2}}

	for _, tc := range []struct {
		name      string
		version   kmip.ProtocolVersion
		indicator kmip.ValidityIndicator
		mac       ttlv.Struct
		signature ttlv.Struct
	}{
		{"v1.2 not set", kmip.V1_2, 0, ttlv.Struct{id, indicator(0)}, ttlv.Struct{id, indicator(0), data}},
		{"v1.4 not set", kmip.V1_4, 0, ttlv.Struct{id, indicator(0), correlation}, ttlv.Struct{id, indicator(0), data, correlation}},
		{"v2.0 not set", kmip.V2_0, 0, ttlv.Struct{id, correlation}, ttlv.Struct{id, data, correlation}},
		{"v2.0 set", kmip.V2_0, kmip.ValidityIndicatorInvalid,
			ttlv.Struct{id, indicator(kmip.ValidityIndicatorInvalid), correlation},
			ttlv.Struct{id, indicator(kmip.ValidityIndicatorInvalid), data, correlation}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encode := func(payload any) []byte {
				enc := ttlv.NewTTLVEncoder()
				enc.SetVersion(tc.version)
				enc.TagAny(kmip.TagResponsePayload, payload)
				return enc.Bytes()
			}
			// The payloads are encoded the same way by pointer and by value.
			mac := payloads.MACVerifyResponsePayload{UniqueIdentifier: "id", ValidityIndicator: tc.indicator, CorrelationValue: []byte{2}}
			want := ttlv.MarshalTTLV(ttlv.Value{Tag: kmip.TagResponsePayload, Value: tc.mac})
			require.Equal(t, want, encode(&mac))
			require.Equal(t, want, encode(mac))

			signature := payloads.SignatureVerifyResponsePayload{UniqueIdentifier: "id", ValidityIndicator: tc.indicator, Data: []byte{1}, CorrelationValue: []byte{2}}
			want = ttlv.MarshalTTLV(ttlv.Value{Tag: kmip.TagResponsePayload, Value: tc.signature})
			require.Equal(t, want, encode(&signature))
			require.Equal(t, want, encode(signature))

			// The handlers return a nil payload with their errors.
			require.Empty(t, encode((*payloads.MACVerifyResponsePayload)(nil)))
			require.Empty(t, encode((*payloads.SignatureVerifyResponsePayload)(nil)))
		})
	}
}

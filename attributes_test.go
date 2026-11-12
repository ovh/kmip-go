package kmip

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/ovh/kmip-go/ttlv"

	"github.com/stretchr/testify/require"
)

func TestAttribute_EncodeDecode(t *testing.T) {
	attr := Attribute{
		AttributeName: AttributeNameName,
		AttributeValue: Name{
			NameType:  NameTypeUninterpretedTextString,
			NameValue: "foobar",
		},
	}
	bytes := ttlv.MarshalTTLV(&attr)

	newAttr := Attribute{}
	err := ttlv.UnmarshalTTLV(bytes, &newAttr)
	require.NoError(t, err)
	require.EqualValues(t, attr, newAttr)

	index := int32(12)
	attr.AttributeIndex = &index
	bytes = ttlv.MarshalTTLV(&attr)

	newAttr = Attribute{}
	err = ttlv.UnmarshalTTLV(bytes, &newAttr)
	require.NoError(t, err)
	require.EqualValues(t, attr, newAttr)
}

func TestAttributes_EncodeDecode(t *testing.T) {
	attrs := Attributes{
		CryptographicAlgorithm: ptrTo(CryptographicAlgorithmAES),
		CryptographicLength:    ptrTo[int32](256),
		Name: []Name{
			{NameValue: "foo", NameType: NameTypeUninterpretedTextString},
			{NameValue: "bar", NameType: NameTypeUninterpretedTextString},
		},
		ObjectGroup:           []string{"group1", "group2"},
		ProtectionLevel:       ptrTo(ProtectionLevelHigh),
		ProtectionStorageMask: ptrTo(ProtectionStorageHardware | ProtectionStorageOnPremises),
		QuantumSafe:           ptrTo(true),
		ShortUniqueIdentifier: []byte{0x01, 0x02},
		VendorAttribute: []VendorAttribute{
			{VendorIdentification: "x", AttributeName: "foo", AttributeValue: ttlv.Value{Tag: TagAttributeValue, Value: "bar"}},
		},
		Unknown: []ttlv.Value{{Tag: 0x540001, Value: "unknown"}},
	}
	bytes := ttlv.MarshalTTLV(&attrs)

	newAttrs := Attributes{}
	err := ttlv.UnmarshalTTLV(bytes, &newAttrs)
	require.NoError(t, err)
	require.EqualValues(t, attrs, newAttrs)
}

func TestAttributes_DecodeAnyOrder(t *testing.T) {
	bytes := ttlv.MarshalTTLV(ttlv.Value{Tag: TagAttributes, Value: ttlv.Struct{
		{Tag: TagObjectGroup, Value: "group1"},
		{Tag: 0x540001, Value: "unknown"},
		{Tag: TagQuantumSafe, Value: true},
		{Tag: TagCryptographicLength, Value: int32(256)},
		{Tag: TagNISTKeyType, Value: ttlv.Enum(NISTKeyTypeSymmetricDataEncryptionKey)},
		{Tag: TagObjectGroup, Value: "group2"},
		{Tag: TagNISTKeyType, Value: ttlv.Enum(NISTKeyTypeSymmetricKeyWrappingKey)},
	}})

	attrs := Attributes{}
	err := ttlv.UnmarshalTTLV(bytes, &attrs)
	require.NoError(t, err)
	require.EqualValues(t, Attributes{
		CryptographicLength: ptrTo[int32](256),
		NISTKeyType:         []NISTKeyType{NISTKeyTypeSymmetricDataEncryptionKey, NISTKeyTypeSymmetricKeyWrappingKey},
		ObjectGroup:         []string{"group1", "group2"},
		QuantumSafe:         ptrTo(true),
		Unknown:             []ttlv.Value{{Tag: 0x540001, Value: "unknown"}},
	}, attrs)
}

func TestVendorAttribute_TypedValues(t *testing.T) {
	formats := map[string]struct {
		marshal   func(any) []byte
		unmarshal func([]byte, any) error
	}{
		"TTLV": {ttlv.MarshalTTLV, ttlv.UnmarshalTTLV},
		"JSON": {ttlv.MarshalJSON, ttlv.UnmarshalJSON},
		"XML":  {ttlv.MarshalXML, ttlv.UnmarshalXML},
	}
	values := []struct {
		name     string
		value    any
		expected any
	}{
		{"enum", CryptographicAlgorithmAES, ttlv.Enum(CryptographicAlgorithmAES)},
		{"bitmask", CryptographicUsageEncrypt | CryptographicUsageDecrypt, int32(CryptographicUsageEncrypt | CryptographicUsageDecrypt)},
		{"struct", Name{NameValue: "foo", NameType: NameTypeUninterpretedTextString}, ttlv.Struct{
			{Tag: TagNameValue, Value: "foo"},
			{Tag: TagNameType, Value: ttlv.Enum(NameTypeUninterpretedTextString)},
		}},
		{"generic", ttlv.Value{Tag: TagAttributeValue, Value: "bar"}, "bar"},
	}
	for fname, format := range formats {
		for _, tc := range values {
			t.Run(fname+"/"+tc.name, func(t *testing.T) {
				attrs := Attributes{VendorAttribute: []VendorAttribute{
					{VendorIdentification: "x", AttributeName: "foo", AttributeValue: tc.value},
				}}
				got := Attributes{}
				require.NoError(t, format.unmarshal(format.marshal(&attrs), &got))
				require.Equal(t, []VendorAttribute{{
					VendorIdentification: "x",
					AttributeName:        "foo",
					AttributeValue:       ttlv.Value{Tag: TagAttributeValue, Value: tc.expected},
				}}, got.VendorAttribute)
			})
		}
	}
}

func TestAttributes_DecodeReused(t *testing.T) {
	first := Attributes{
		Sensitive:       ptrTo(true),
		Name:            []Name{{NameValue: "foo", NameType: NameTypeUninterpretedTextString}},
		VendorAttribute: []VendorAttribute{{VendorIdentification: "x", AttributeName: "foo", AttributeValue: ttlv.Value{Tag: TagAttributeValue, Value: "bar"}}},
		Unknown:         []ttlv.Value{{Tag: 0x540001, Value: "unknown"}},
	}
	second := Attributes{
		Name: []Name{{NameValue: "bar", NameType: NameTypeUninterpretedTextString}},
	}

	attrs := Attributes{}
	require.NoError(t, ttlv.UnmarshalTTLV(ttlv.MarshalTTLV(&first), &attrs))
	require.EqualValues(t, first, attrs)

	require.NoError(t, ttlv.UnmarshalTTLV(ttlv.MarshalTTLV(&second), &attrs))
	require.EqualValues(t, second, attrs)

	require.NoError(t, ttlv.UnmarshalTTLV(ttlv.MarshalTTLV(&Attributes{}), &attrs))
	require.EqualValues(t, Attributes{}, attrs)
}

func TestAttributes_AllFieldsListed(t *testing.T) {
	listed := map[string]bool{}
	for _, f := range getAttributesV2Fields().list {
		listed[tagNames[f.tag]] = true
	}
	ty := reflect.TypeFor[Attributes]()
	for i := range ty.NumField() {
		name := ty.Field(i).Name
		if name == "VendorAttribute" || name == "Unknown" {
			continue
		}
		require.True(t, listed[name], "field %s is not listed in attributesV2", name)
	}
}

func TestAttributeName_IsV2Only(t *testing.T) {
	require.True(t, AttributeNameQuantumSafe.IsV2Only())
	require.False(t, AttributeNameCryptographicLength.IsV2Only())
	// Removed in KMIP 2.0
	require.False(t, AttributeNameOperationPolicyName.IsV2Only())
	require.False(t, AttributeName("x-foo").IsV2Only())
}

func TestAttributes_FromList(t *testing.T) {
	attrs, err := AttributesFromList([]Attribute{
		{AttributeName: AttributeNameCryptographicAlgorithm, AttributeValue: CryptographicAlgorithmAES},
		{AttributeName: AttributeNameObjectGroup, AttributeValue: "group1"},
		{AttributeName: AttributeNameObjectGroup, AttributeValue: "group2"},
		{AttributeName: AttributeNameQuantumSafe, AttributeValue: true},
		{AttributeName: "x-foo", AttributeValue: "bar"},
	})
	require.NoError(t, err)
	require.EqualValues(t, Attributes{
		CryptographicAlgorithm: ptrTo(CryptographicAlgorithmAES),
		ObjectGroup:            []string{"group1", "group2"},
		QuantumSafe:            ptrTo(true),
		VendorAttribute:        []VendorAttribute{{VendorIdentification: "x", AttributeName: "foo", AttributeValue: "bar"}},
	}, attrs)

	_, err = AttributesFromList([]Attribute{{AttributeName: AttributeNameOperationPolicyName, AttributeValue: "default"}})
	require.Error(t, err, "attribute removed in KMIP 2.0")
	_, err = AttributesFromList([]Attribute{{AttributeName: AttributeNameCryptographicLength, AttributeValue: "256"}})
	require.Error(t, err, "invalid value type")
	_, err = AttributesFromList([]Attribute{
		{AttributeName: AttributeNameCryptographicLength, AttributeValue: int32(256)},
		{AttributeName: AttributeNameCryptographicLength, AttributeValue: int32(128)},
	})
	require.Error(t, err, "single-instance attribute set twice")
}

func TestAttributes_ToList(t *testing.T) {
	attrs := Attributes{
		CryptographicAlgorithm: ptrTo(CryptographicAlgorithmAES),
		ObjectGroup:            []string{"group1", "group2"},
		QuantumSafe:            ptrTo(true),
		VendorAttribute: []VendorAttribute{
			{VendorIdentification: "x", AttributeName: "foo", AttributeValue: "bar"},
			{VendorIdentification: "acme", AttributeName: "foo", AttributeValue: "bar"},
		},
		Unknown: []ttlv.Value{{Tag: 0x540001, Value: "unknown"}},
	}
	require.EqualValues(t, []Attribute{
		{AttributeName: AttributeNameCryptographicAlgorithm, AttributeValue: CryptographicAlgorithmAES},
		{AttributeName: AttributeNameObjectGroup, AttributeValue: "group1"},
		{AttributeName: AttributeNameObjectGroup, AttributeValue: "group2"},
		{AttributeName: "x-foo", AttributeValue: "bar"},
	}, attrs.ToList())
}

func TestAttributeReference_EncodeDecode(t *testing.T) {
	for _, ref := range []AttributeReference{
		{Tag: TagCryptographicAlgorithm},
		{VendorIdentification: "x", AttributeName: "foo"},
	} {
		bytes := ttlv.MarshalTTLV(&ref)

		newRef := AttributeReference{}
		err := ttlv.UnmarshalTTLV(bytes, &newRef)
		require.NoError(t, err)
		require.Equal(t, ref, newRef)
	}

	require.Equal(t, "CryptographicAlgorithm", ttlv.EnumName(TagTag, TagCryptographicAlgorithm))
}

func TestAttributeReference_GenericDecode(t *testing.T) {
	ref := AttributeReference{Tag: TagCryptographicLength}
	for name, format := range map[string]struct {
		marshal   func(any) []byte
		unmarshal func([]byte, any) error
	}{
		"TTLV": {ttlv.MarshalTTLV, ttlv.UnmarshalTTLV},
		"JSON": {ttlv.MarshalJSON, ttlv.UnmarshalJSON},
		"XML":  {ttlv.MarshalXML, ttlv.UnmarshalXML},
	} {
		t.Run(name, func(t *testing.T) {
			val := ttlv.Value{}
			require.NoError(t, format.unmarshal(format.marshal(&ref), &val))
			require.Equal(t, ttlv.Value{Tag: TagAttributeReference, Value: ttlv.Enum(TagCryptographicLength)}, val)
		})
	}
}

// versionedValue is a test value whose encoding is the protocol version of the encoder.
type versionedValue struct{}

func (versionedValue) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	if v := e.Version(); v != nil {
		e.TextString(tag, fmt.Sprintf("%d.%d", v.Major(), v.Minor()))
		return
	}
	e.TextString(tag, "none")
}

func TestVendorAttribute_EncoderVersion(t *testing.T) {
	attrs := Attributes{VendorAttribute: []VendorAttribute{
		{VendorIdentification: "x", AttributeName: "foo", AttributeValue: versionedValue{}},
	}}
	for _, tc := range []struct {
		version  ttlv.Version
		expected string
	}{
		{nil, "none"},
		{V2_0, "2.0"},
		{V2_1, "2.1"},
	} {
		enc := ttlv.NewTTLVEncoder()
		enc.SetVersion(tc.version)
		enc.TagAny(TagAttributes, &attrs)

		got := Attributes{}
		require.NoError(t, ttlv.UnmarshalTTLV(enc.Bytes(), &got))
		require.Equal(t, ttlv.Value{Tag: TagAttributeValue, Value: tc.expected}, got.VendorAttribute[0].AttributeValue)
	}
}

func TestAttributeReferenceForName(t *testing.T) {
	ref, err := AttributeReferenceForName(AttributeNameCryptographicAlgorithm)
	require.NoError(t, err)
	require.Equal(t, AttributeReference{Tag: TagCryptographicAlgorithm}, ref)

	ref, err = AttributeReferenceForName("x-foo")
	require.NoError(t, err)
	require.Equal(t, AttributeReference{VendorIdentification: "x", AttributeName: "foo"}, ref)

	_, err = AttributeReferenceForName(AttributeNameOperationPolicyName)
	require.Error(t, err, "attribute removed in KMIP 2.0")
}

func ptrTo[T any](v T) *T {
	return &v
}

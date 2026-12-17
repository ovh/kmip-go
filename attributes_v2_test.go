package kmip

import (
	"testing"

	"github.com/ovh/kmip-go/ttlv"

	"github.com/stretchr/testify/require"
)

var testFormats = map[string]struct {
	marshal   func(any) []byte
	unmarshal func([]byte, any) error
}{
	"TTLV": {ttlv.MarshalTTLV, ttlv.UnmarshalTTLV},
	"JSON": {ttlv.MarshalJSON, ttlv.UnmarshalJSON},
	"XML":  {ttlv.MarshalXML, ttlv.UnmarshalXML},
}

func TestAttributes_EncodeDecode(t *testing.T) {
	attrs := Attributes{
		Attribute: []Attribute{
			{AttributeName: AttributeNameObjectGroup, AttributeValue: "group1"},
			{AttributeName: AttributeNameCryptographicAlgorithm, AttributeValue: CryptographicAlgorithmAES},
			{AttributeName: AttributeNameCryptographicLength, AttributeValue: int32(256)},
			{AttributeName: AttributeNameName, AttributeValue: Name{NameValue: "foo", NameType: NameTypeUninterpretedTextString}},
			{AttributeName: AttributeNameObjectGroup, AttributeValue: "group2"},
			{AttributeName: AttributeNameProtectionStorageMask, AttributeValue: ProtectionStorageHardware | ProtectionStorageOnPremises},
			{AttributeName: AttributeNameQuantumSafe, AttributeValue: true},
			{AttributeName: AttributeNameShortUniqueIdentifier, AttributeValue: []byte{0x01, 0x02}},
		},
		VendorAttribute: []VendorAttribute{
			{VendorIdentification: "x", AttributeName: "foo", AttributeValue: ttlv.Value{Tag: TagAttributeValue, Value: "bar"}},
			{VendorIdentification: "x", AttributeName: "enum", AttributeValue: ttlv.Value{Tag: TagAttributeValue, Value: ttlv.Enum(3)}},
		},
		Unknown: []ttlv.Value{{Tag: 0x540001, Value: "unknown"}},
	}
	for name, format := range testFormats {
		t.Run(name, func(t *testing.T) {
			// The attributes already in the receiver are dropped.
			got := Attributes{
				Attribute:       []Attribute{{AttributeName: AttributeNameSensitive, AttributeValue: true}},
				VendorAttribute: []VendorAttribute{{VendorIdentification: "x", AttributeName: "old"}},
				Unknown:         []ttlv.Value{{Tag: 0x540002, Value: "old"}},
			}
			require.NoError(t, format.unmarshal(format.marshal(&attrs), &got))
			require.Equal(t, attrs, got)
		})
	}
}

func TestAttributes_Encoding(t *testing.T) {
	index := int32(1)
	attrs := Attributes{
		Attribute: []Attribute{
			{AttributeName: AttributeNameCryptographicLength, AttributeIndex: &index, AttributeValue: int32(256)},
			{AttributeName: AttributeNamePKCS_12FriendlyName, AttributeValue: "bar"},
		},
		VendorAttribute: []VendorAttribute{{VendorIdentification: "x", AttributeName: "foo", AttributeValue: "baz"}},
	}
	got := ttlv.Value{}
	require.NoError(t, ttlv.UnmarshalTTLV(ttlv.MarshalTTLV(&attrs), &got))
	require.Equal(t, ttlv.Value{Tag: TagAttributes, Value: ttlv.Struct{
		{Tag: TagCryptographicLength, Value: int32(256)},
		{Tag: TagPKCS_12FriendlyName, Value: "bar"},
		{Tag: TagAttribute, Value: ttlv.Struct{
			{Tag: TagVendorIdentification, Value: "x"},
			{Tag: TagAttributeName, Value: "foo"},
			{Tag: TagAttributeValue, Value: "baz"},
		}},
	}}, got)
}

func TestAttribute_V2OnlyInV1(t *testing.T) {
	// In KMIP 1.x, the attributes of KMIP 2.0 are unknown: their values are decoded as is, whatever their types are.
	for _, value := range []any{true, "foo"} {
		attr := Attribute{AttributeName: AttributeNameQuantumSafe, AttributeValue: value}
		got := Attribute{}
		require.NoError(t, ttlv.UnmarshalTTLV(ttlv.MarshalTTLV(&attr), &got))
		require.Equal(t, ttlv.Value{Tag: TagAttributeValue, Value: value}, got.AttributeValue)
	}
}

func TestAttributes_EncodeNotInV2(t *testing.T) {
	for _, name := range []AttributeName{"x-foo", "Foo", AttributeNameOperationPolicyName, AttributeNameCertificateIssuer} {
		attrs := Attributes{Attribute: []Attribute{{AttributeName: name, AttributeValue: "bar"}}}
		require.Panics(t, func() { ttlv.MarshalTTLV(&attrs) }, name)
	}
}

func TestAttributeReference_EncodeDecode(t *testing.T) {
	for _, ref := range []AttributeReference{
		{Tag: TagCryptographicAlgorithm},
		{Tag: 0x540001},
		{VendorIdentification: "x", AttributeName: "foo"},
	} {
		for name, format := range testFormats {
			t.Run(name, func(t *testing.T) {
				got := AttributeReference{}
				require.NoError(t, format.unmarshal(format.marshal(&ref), &got))
				require.Equal(t, ref, got)
			})
		}
	}
	require.Contains(t, string(ttlv.MarshalXML(&AttributeReference{Tag: TagCryptographicAlgorithm})), `value="CryptographicAlgorithm"`)
}

func TestAttributeReference_GenericDecode(t *testing.T) {
	ref := AttributeReference{Tag: TagCryptographicLength}
	for name, format := range testFormats {
		t.Run(name, func(t *testing.T) {
			val := ttlv.Value{}
			require.NoError(t, format.unmarshal(format.marshal(&ref), &val))
			require.Equal(t, ttlv.Value{Tag: TagAttributeReference, Value: ttlv.Enum(TagCryptographicLength)}, val)
		})
	}
}

func TestAttributeReferenceForName(t *testing.T) {
	for name, tag := range map[AttributeName]int{
		AttributeNameCryptographicAlgorithm:    TagCryptographicAlgorithm,
		AttributeNameQuantumSafe:               TagQuantumSafe,
		AttributeNamePKCS_12FriendlyName:       TagPKCS_12FriendlyName,
		AttributeNameX509CertificateIdentifier: TagX_509CertificateIdentifier,
	} {
		ref, err := AttributeReferenceForName(name)
		require.NoError(t, err)
		require.Equal(t, AttributeReference{Tag: tag}, ref)

		got, ok := AttributeNameForTag(tag)
		require.True(t, ok)
		require.Equal(t, name, got)
	}

	for _, name := range []AttributeName{"x-foo", "Foo", AttributeNameOperationPolicyName, AttributeNameCertificateIssuer} {
		_, err := AttributeReferenceForName(name)
		require.Error(t, err, name)
	}
	_, ok := AttributeNameForTag(TagCertificateIssuer)
	require.False(t, ok)
}

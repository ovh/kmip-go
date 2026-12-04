package kmip

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ovh/kmip-go/ttlv"
)

type AttributeName string

// IsCustom determines whether the AttributeName is considered custom.
// It returns true if the attribute name starts with "x-" or "y-", indicating a custom attribute.
func (atn AttributeName) IsCustom() bool {
	n := string(atn)
	return strings.HasPrefix(n, "x-") || strings.HasPrefix(n, "y-")
}

const (
	AttributeNameUniqueIdentifier AttributeName = "Unique Identifier"
	AttributeNameName             AttributeName = "Name"
	AttributeNameObjectType       AttributeName = "Object Type"
	// Deprecated: deprecated as of kmip 1.3.
	AttributeNameOperationPolicyName           AttributeName = "Operation Policy Name"
	AttributeNameObjectGroup                   AttributeName = "Object Group"
	AttributeNameContactInformation            AttributeName = "Contact Information"
	AttributeNameInitialDate                   AttributeName = "Initial Date"
	AttributeNameActivationDate                AttributeName = "Activation Date"
	AttributeNameProcessStartDate              AttributeName = "Process Start Date"
	AttributeNameProtectStopDate               AttributeName = "Protect Stop Date"
	AttributeNameDeactivationDate              AttributeName = "Deactivation Date"
	AttributeNameDestroyDate                   AttributeName = "Destroy Date"
	AttributeNameCompromiseOccurrenceDate      AttributeName = "Compromise Occurrence Date"
	AttributeNameCompromiseDate                AttributeName = "Compromise Date"
	AttributeNameArchiveDate                   AttributeName = "Archive Date"
	AttributeNameLastChangeDate                AttributeName = "Last Change Date"
	AttributeNameCryptographicLength           AttributeName = "Cryptographic Length"
	AttributeNameLeaseTime                     AttributeName = "Lease Time"
	AttributeNameCryptographicAlgorithm        AttributeName = "Cryptographic Algorithm"
	AttributeNameCryptographicParameters       AttributeName = "Cryptographic Parameters"
	AttributeNameCryptographicDomainParameters AttributeName = "Cryptographic Domain Parameters"
	AttributeNameCertificateType               AttributeName = "Certificate Type"
	AttributeNameDigest                        AttributeName = "Digest"
	AttributeNameCryptographicUsageMask        AttributeName = "Cryptographic Usage Mask"
	AttributeNameState                         AttributeName = "State"
	AttributeNameRevocationReason              AttributeName = "Revocation Reason"
	AttributeNameLink                          AttributeName = "Link"
	// Deprecated: deprecated as of kmip 1.1.
	AttributeNameCertificateIdentifier AttributeName = "Certificate Identifier"
	// Deprecated: deprecated as of kmip 1.1.
	AttributeNameCertificateSubject AttributeName = "Certificate Subject"
	// Deprecated: deprecated as of kmip 1.1.
	AttributeNameCertificateIssuer              AttributeName = "Certificate Issuer"
	AttributeNameUsageLimits                    AttributeName = "Usage Limits"
	AttributeNameApplicationSpecificInformation AttributeName = "Application Specific Information"

	// KMIP 1.1.
	AttributeNameCertificateLength         AttributeName = "Certificate Length"
	AttributeNameFresh                     AttributeName = "Fresh"
	AttributeNameX509CertificateIdentifier AttributeName = "X.509 Certificate Identifier"
	AttributeNameX509CertificateSubject    AttributeName = "X.509 Certificate Subject"
	AttributeNameX509CertificateIssuer     AttributeName = "X.509 Certificate Issuer"
	AttributeNameDigitalSignatureAlgorithm AttributeName = "Digital Signature Algorithm"

	// KMIP 1.2.
	AttributeNameAlternativeName      AttributeName = "Alternative Name"
	AttributeNameKeyValuePresent      AttributeName = "Key Value Present"
	AttributeNameKeyValueLocation     AttributeName = "Key Value Location"
	AttributeNameOriginalCreationDate AttributeName = "Original Creation Date"

	// KMIP 1.3.
	AttributeNameRandomNumberGenerator AttributeName = "Random Number Generator"

	// KMIP 1.4.
	AttributeNamePKCS_12FriendlyName AttributeName = "PKCS#12 Friendly Name"
	AttributeNameDescription         AttributeName = "Description"
	AttributeNameComment             AttributeName = "Comment"
	AttributeNameSensitive           AttributeName = "Sensitive"
	AttributeNameAlwaysSensitive     AttributeName = "Always Sensitive"
	AttributeNameExtractable         AttributeName = "Extractable"
	AttributeNameNeverExtractable    AttributeName = "Never Extractable"
)

// KMIP 2.0.
// These attributes do not exist in KMIP 1.x, so they are not listed in [AllAttributeNames].
// Their names are used to convert KMIP 2.0 [Attributes] from and to a KMIP 1.x list of [Attribute].
const (
	AttributeNameKeyFormatType         AttributeName = "Key Format Type"
	AttributeNameNISTKeyType           AttributeName = "NIST Key Type"
	AttributeNameOpaqueDataType        AttributeName = "Opaque Data Type"
	AttributeNameProtectionLevel       AttributeName = "Protection Level"
	AttributeNameProtectionPeriod      AttributeName = "Protection Period"
	AttributeNameProtectionStorageMask AttributeName = "Protection Storage Mask"
	AttributeNameQuantumSafe           AttributeName = "Quantum Safe"
	AttributeNameShortUniqueIdentifier AttributeName = "Short Unique Identifier"
)

var AllAttributeNames = []AttributeName{
	AttributeNameUniqueIdentifier, AttributeNameName, AttributeNameObjectType, AttributeNameOperationPolicyName, AttributeNameObjectGroup,
	AttributeNameContactInformation, AttributeNameInitialDate, AttributeNameActivationDate, AttributeNameProcessStartDate, AttributeNameProtectStopDate,
	AttributeNameDeactivationDate, AttributeNameDestroyDate, AttributeNameCompromiseOccurrenceDate, AttributeNameCompromiseDate, AttributeNameArchiveDate,
	AttributeNameLastChangeDate, AttributeNameCryptographicLength, AttributeNameLeaseTime, AttributeNameCryptographicAlgorithm, AttributeNameCryptographicParameters,
	AttributeNameCryptographicDomainParameters, AttributeNameCertificateType, AttributeNameDigest, AttributeNameCryptographicUsageMask, AttributeNameState, AttributeNameRevocationReason,
	AttributeNameLink, AttributeNameCertificateIdentifier, AttributeNameCertificateSubject, AttributeNameCertificateIssuer, AttributeNameUsageLimits,
	AttributeNameApplicationSpecificInformation, AttributeNameCertificateLength, AttributeNameFresh, AttributeNameX509CertificateIdentifier, AttributeNameX509CertificateSubject,
	AttributeNameX509CertificateIssuer, AttributeNameDigitalSignatureAlgorithm, AttributeNameAlternativeName, AttributeNameKeyValuePresent, AttributeNameKeyValueLocation,
	AttributeNameOriginalCreationDate, AttributeNameRandomNumberGenerator, AttributeNamePKCS_12FriendlyName, AttributeNameDescription, AttributeNameComment, AttributeNameSensitive,
	AttributeNameAlwaysSensitive, AttributeNameExtractable, AttributeNameNeverExtractable,
}

var attrTypes = map[AttributeName]reflect.Type{
	AttributeNameUniqueIdentifier:               reflect.TypeFor[string](),
	AttributeNameName:                           reflect.TypeFor[Name](),
	AttributeNameObjectType:                     reflect.TypeFor[ObjectType](),
	AttributeNameOperationPolicyName:            reflect.TypeFor[string](),
	AttributeNameObjectGroup:                    reflect.TypeFor[string](),
	AttributeNameContactInformation:             reflect.TypeFor[string](),
	AttributeNameInitialDate:                    reflect.TypeFor[time.Time](),
	AttributeNameActivationDate:                 reflect.TypeFor[time.Time](),
	AttributeNameProcessStartDate:               reflect.TypeFor[time.Time](),
	AttributeNameProtectStopDate:                reflect.TypeFor[time.Time](),
	AttributeNameDeactivationDate:               reflect.TypeFor[time.Time](),
	AttributeNameDestroyDate:                    reflect.TypeFor[time.Time](),
	AttributeNameCompromiseOccurrenceDate:       reflect.TypeFor[time.Time](),
	AttributeNameCompromiseDate:                 reflect.TypeFor[time.Time](),
	AttributeNameArchiveDate:                    reflect.TypeFor[time.Time](),
	AttributeNameLastChangeDate:                 reflect.TypeFor[time.Time](),
	AttributeNameCryptographicLength:            reflect.TypeFor[int32](),
	AttributeNameLeaseTime:                      reflect.TypeFor[time.Duration](),
	AttributeNameCryptographicAlgorithm:         reflect.TypeFor[CryptographicAlgorithm](),
	AttributeNameCryptographicParameters:        reflect.TypeFor[CryptographicParameters](),
	AttributeNameCryptographicDomainParameters:  reflect.TypeFor[CryptographicDomainParameters](),
	AttributeNameCertificateType:                reflect.TypeFor[CertificateType](),
	AttributeNameDigest:                         reflect.TypeFor[Digest](),
	AttributeNameCryptographicUsageMask:         reflect.TypeFor[CryptographicUsageMask](),
	AttributeNameState:                          reflect.TypeFor[State](),
	AttributeNameRevocationReason:               reflect.TypeFor[RevocationReason](),
	AttributeNameLink:                           reflect.TypeFor[Link](),
	AttributeNameCertificateIdentifier:          reflect.TypeFor[CertificateIdentifier](),
	AttributeNameCertificateSubject:             reflect.TypeFor[CertificateSubject](),
	AttributeNameCertificateIssuer:              reflect.TypeFor[CertificateIssuer](),
	AttributeNameUsageLimits:                    reflect.TypeFor[UsageLimits](),
	AttributeNameApplicationSpecificInformation: reflect.TypeFor[ApplicationSpecificInformation](),

	AttributeNameCertificateLength:         reflect.TypeFor[int32](),
	AttributeNameFresh:                     reflect.TypeFor[bool](),
	AttributeNameX509CertificateIdentifier: reflect.TypeFor[X_509CertificateIdentifier](),
	AttributeNameX509CertificateSubject:    reflect.TypeFor[X_509CertificateSubject](),
	AttributeNameX509CertificateIssuer:     reflect.TypeFor[X_509CertificateIssuer](),
	AttributeNameDigitalSignatureAlgorithm: reflect.TypeFor[DigitalSignatureAlgorithm](),

	AttributeNameAlternativeName:      reflect.TypeFor[AlternativeName](),
	AttributeNameKeyValuePresent:      reflect.TypeFor[bool](),
	AttributeNameKeyValueLocation:     reflect.TypeFor[KeyValueLocation](),
	AttributeNameOriginalCreationDate: reflect.TypeFor[time.Time](),

	AttributeNameRandomNumberGenerator: reflect.TypeFor[RNGParameters](),

	AttributeNamePKCS_12FriendlyName: reflect.TypeFor[string](),
	AttributeNameDescription:         reflect.TypeFor[string](),
	AttributeNameComment:             reflect.TypeFor[string](),
	AttributeNameSensitive:           reflect.TypeFor[bool](),
	AttributeNameAlwaysSensitive:     reflect.TypeFor[bool](),
	AttributeNameExtractable:         reflect.TypeFor[bool](),
	AttributeNameNeverExtractable:    reflect.TypeFor[bool](),
}

func newAttribute(name AttributeName) reflect.Value {
	if name.IsCustom() {
		return reflect.ValueOf(&ttlv.Value{})
	}
	ty, ok := attrTypes[name]
	if !ok {
		return reflect.ValueOf(&ttlv.Value{})
	}
	return reflect.New(ty)
}

type Name struct {
	NameValue string   `ttlv:",omitempty"`
	NameType  NameType `ttlv:",omitempty"`
}

type TemplateAttribute struct {
	// Deprecated: deprecated as of kmip 1.3
	Name      []Name
	Attribute []Attribute
}

// func (tpl *TemplateAttribute) AppendAttribute(name AttributeName, value any) {
// 	cnt := int32(0)
// 	for _, attr := range tpl.Attribute {
// 		if attr.AttributeName == name {
// 			if idx := attr.AttributeIndex; idx != nil && *idx >= cnt {
// 				cnt = *idx + 1
// 				continue
// 			}
// 			cnt++
// 		}
// 	}
// 	tpl.Attribute = append(tpl.Attribute, Attribute{AttributeName: name, AttributeIndex: &cnt, AttributeValue: value})
// }

type Attribute struct {
	AttributeName  AttributeName
	AttributeIndex *int32
	AttributeValue any
}

func (att *Attribute) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		attName, err := d.TextString(TagAttributeName)
		if err != nil {
			return err
		}
		att.AttributeName = AttributeName(attName)
		if d.Tag() == TagAttributeIndex {
			idx, err := d.Integer(TagAttributeIndex)
			if err != nil {
				return err
			}
			att.AttributeIndex = &idx
		}
		attr := newAttribute(att.AttributeName)
		if attr.IsNil() {
			return d.Next()
		}
		if err := d.TagAny(TagAttributeValue, attr.Interface()); err != nil {
			return err
		}
		att.AttributeValue = attr.Elem().Interface()
		return nil
	})
}

// Attributes is the KMIP 2.0 attributes structure. It replaces the KMIP 1.x [TemplateAttribute] and list of [Attribute].
// It's used under the Attributes tag, but also under the Common Attributes, Private Key Attributes
// and Public Key Attributes tags.
//
// Each attribute is encoded with its own tag. Single-instance attributes are pointers (nil when absent),
// while multi-instance attributes are slices. Attributes are decoded in any order, and the ones with an unknown tag
// are kept as is in the Unknown field, then re-encoded at the end of the structure.
type Attributes struct {
	ActivationDate                 *time.Time
	AlternativeName                []AlternativeName
	AlwaysSensitive                *bool
	ApplicationSpecificInformation []ApplicationSpecificInformation
	ArchiveDate                    *time.Time
	CertificateLength              *int32
	CertificateType                *CertificateType
	Comment                        *string
	CompromiseDate                 *time.Time
	CompromiseOccurrenceDate       *time.Time
	ContactInformation             *string
	CryptographicAlgorithm         *CryptographicAlgorithm
	CryptographicDomainParameters  *CryptographicDomainParameters
	CryptographicLength            *int32
	CryptographicParameters        []CryptographicParameters
	CryptographicUsageMask         *CryptographicUsageMask
	DeactivationDate               *time.Time
	Description                    *string
	DestroyDate                    *time.Time
	Digest                         []Digest
	DigitalSignatureAlgorithm      []DigitalSignatureAlgorithm
	Extractable                    *bool
	Fresh                          *bool
	InitialDate                    *time.Time
	KeyFormatType                  *KeyFormatType
	KeyValueLocation               []KeyValueLocation
	KeyValuePresent                *bool
	LastChangeDate                 *time.Time
	LeaseTime                      *time.Duration
	Link                           []Link
	Name                           []Name
	NeverExtractable               *bool
	NISTKeyType                    []NISTKeyType
	ObjectGroup                    []string
	ObjectType                     *ObjectType
	OpaqueDataType                 *OpaqueDataType
	OriginalCreationDate           *time.Time
	PKCS_12FriendlyName            *string
	ProcessStartDate               *time.Time
	ProtectStopDate                *time.Time
	ProtectionLevel                *ProtectionLevel
	ProtectionPeriod               *time.Duration
	ProtectionStorageMask          *ProtectionStorageMask
	QuantumSafe                    *bool
	RandomNumberGenerator          *RNGParameters
	RevocationReason               *RevocationReason
	Sensitive                      *bool
	ShortUniqueIdentifier          []byte
	State                          *State
	UniqueIdentifier               *string
	UsageLimits                    *UsageLimits
	X_509CertificateIdentifier     *X_509CertificateIdentifier
	X_509CertificateIssuer         *X_509CertificateIssuer
	X_509CertificateSubject        *X_509CertificateSubject

	// VendorAttribute holds the vendor specific attributes, encoded with the Attribute tag.
	VendorAttribute []VendorAttribute

	// Unknown holds the attributes with an unknown tag, as is.
	Unknown []ttlv.Value
}

// VendorAttribute is a KMIP 2.0 vendor specific attribute.
//
// The "x" and "y" vendor identifications are reserved for the KMIP 1.x custom attributes
// (respectively "x-" client side, and "y-" server side custom attributes).
type VendorAttribute struct {
	VendorIdentification string
	AttributeName        string
	// AttributeValue holds the attribute value. When decoded, it's a [ttlv.Value].
	// It can be nil only in the Notify operation.
	AttributeValue any
}

func (va *VendorAttribute) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	e.Struct(tag, func(e *ttlv.Encoder) {
		e.TextString(TagVendorIdentification, va.VendorIdentification)
		e.TextString(TagAttributeName, va.AttributeName)
		if va.AttributeValue != nil {
			e.TagAny(TagAttributeValue, genericAttributeValue(e.Version(), va.AttributeValue))
		}
	})
}

// genericAttributeValue converts a typed vendor attribute value into its generic [ttlv.Value] representation.
// In JSON and XML, the typed enumerations and bitmasks are encoded with their names, which can only be decoded
// with their own tag, and not with the Attribute Value tag. Encoding the generic representation keeps the vendor
// attribute decodable in every format.
// The value is encoded with the given protocol version, which should be the one of the enclosing encoder.
func genericAttributeValue(version ttlv.Version, value any) any {
	switch value.(type) {
	case ttlv.Value, *ttlv.Value:
		return value
	}
	enc := ttlv.NewTTLVEncoder()
	enc.SetVersion(version)
	enc.TagAny(TagAttributeValue, value)
	val := ttlv.Value{}
	if err := ttlv.UnmarshalTTLV(enc.Bytes(), &val); err != nil {
		return value
	}
	return val
}

func (va *VendorAttribute) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		var err error
		if va.VendorIdentification, err = d.TextString(TagVendorIdentification); err != nil {
			return err
		}
		if va.AttributeName, err = d.TextString(TagAttributeName); err != nil {
			return err
		}
		va.AttributeValue = nil
		if d.Tag() == TagAttributeValue {
			val := ttlv.Value{}
			if err := val.TagDecodeTTLV(d, TagAttributeValue); err != nil {
				return err
			}
			va.AttributeValue = val
		}
		return nil
	})
}

// AttributeReference is a KMIP 2.0 reference to an attribute. It references either a standard attribute by its tag,
// encoded as an enumeration, or a vendor attribute by its vendor identification and name, encoded as a structure.
type AttributeReference struct {
	// Tag of the referenced standard attribute. Only used if VendorIdentification and AttributeName are empty.
	Tag int
	// VendorIdentification and AttributeName reference a vendor attribute.
	VendorIdentification string
	AttributeName        string
}

// IsVendor returns true if the reference is to a vendor attribute.
func (ref *AttributeReference) IsVendor() bool {
	return ref.VendorIdentification != "" || ref.AttributeName != ""
}

func (ref *AttributeReference) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	if !ref.IsVendor() {
		//nolint:gosec // tags are 3 bytes long.
		e.Enum(TagTag, tag, uint32(ref.Tag))
		return
	}
	e.Struct(tag, func(e *ttlv.Encoder) {
		e.TextString(TagVendorIdentification, ref.VendorIdentification)
		e.TextString(TagAttributeName, ref.AttributeName)
	})
}

func (ref *AttributeReference) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	*ref = AttributeReference{}
	if d.Type() == ttlv.TypeEnumeration {
		v, err := d.Enum(TagTag, tag)
		ref.Tag = int(v)
		return err
	}
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		var err error
		if ref.VendorIdentification, err = d.TextString(TagVendorIdentification); err != nil {
			return err
		}
		ref.AttributeName, err = d.TextString(TagAttributeName)
		return err
	})
}

// tagEnum is the type of the KMIP 2.0 Tag enumeration, whose values are the tags themselves.
type tagEnum uint32

// attributeReferenceEnum is the type of the Attribute Reference enumeration, whose values are the tags too.
// It's a distinct type from tagEnum, so that each type keeps its own default tag.
type attributeReferenceEnum uint32

func init() {
	// Register the tags names as the Tag enumeration values, so that they are displayed with their name.
	registerTagNames[tagEnum](TagTag)
	// Also register them under the Attribute Reference tag, as the attribute references are encoded with
	// the tags names, and the generic decoders (ie: ttlv.Value) resolve the enumeration names with the wire tag.
	registerTagNames[attributeReferenceEnum](TagAttributeReference)
}

// registerTagNames registers the tags names as the values of the enumeration T, under the given tag.
func registerTagNames[T ~uint32](enumTag int) {
	names := make(map[T]string, len(tagNames))
	for tag, name := range tagNames {
		//nolint:gosec // tags are 3 bytes long.
		names[T(tag)] = name
	}
	ttlv.RegisterEnum(enumTag, names)
}

// attributesV2 lists the attributes of the [Attributes] structure, in their encoding order,
// with their tag and their KMIP 1.x name. The name of the tag is also the name of the [Attributes] field.
var attributesV2 = []struct {
	tag  int
	name AttributeName
}{
	{TagActivationDate, AttributeNameActivationDate},
	{TagAlternativeName, AttributeNameAlternativeName},
	{TagAlwaysSensitive, AttributeNameAlwaysSensitive},
	{TagApplicationSpecificInformation, AttributeNameApplicationSpecificInformation},
	{TagArchiveDate, AttributeNameArchiveDate},
	{TagCertificateLength, AttributeNameCertificateLength},
	{TagCertificateType, AttributeNameCertificateType},
	{TagComment, AttributeNameComment},
	{TagCompromiseDate, AttributeNameCompromiseDate},
	{TagCompromiseOccurrenceDate, AttributeNameCompromiseOccurrenceDate},
	{TagContactInformation, AttributeNameContactInformation},
	{TagCryptographicAlgorithm, AttributeNameCryptographicAlgorithm},
	{TagCryptographicDomainParameters, AttributeNameCryptographicDomainParameters},
	{TagCryptographicLength, AttributeNameCryptographicLength},
	{TagCryptographicParameters, AttributeNameCryptographicParameters},
	{TagCryptographicUsageMask, AttributeNameCryptographicUsageMask},
	{TagDeactivationDate, AttributeNameDeactivationDate},
	{TagDescription, AttributeNameDescription},
	{TagDestroyDate, AttributeNameDestroyDate},
	{TagDigest, AttributeNameDigest},
	{TagDigitalSignatureAlgorithm, AttributeNameDigitalSignatureAlgorithm},
	{TagExtractable, AttributeNameExtractable},
	{TagFresh, AttributeNameFresh},
	{TagInitialDate, AttributeNameInitialDate},
	{TagKeyFormatType, AttributeNameKeyFormatType},
	{TagKeyValueLocation, AttributeNameKeyValueLocation},
	{TagKeyValuePresent, AttributeNameKeyValuePresent},
	{TagLastChangeDate, AttributeNameLastChangeDate},
	{TagLeaseTime, AttributeNameLeaseTime},
	{TagLink, AttributeNameLink},
	{TagName, AttributeNameName},
	{TagNeverExtractable, AttributeNameNeverExtractable},
	{TagNISTKeyType, AttributeNameNISTKeyType},
	{TagObjectGroup, AttributeNameObjectGroup},
	{TagObjectType, AttributeNameObjectType},
	{TagOpaqueDataType, AttributeNameOpaqueDataType},
	{TagOriginalCreationDate, AttributeNameOriginalCreationDate},
	{TagPKCS_12FriendlyName, AttributeNamePKCS_12FriendlyName},
	{TagProcessStartDate, AttributeNameProcessStartDate},
	{TagProtectStopDate, AttributeNameProtectStopDate},
	{TagProtectionLevel, AttributeNameProtectionLevel},
	{TagProtectionPeriod, AttributeNameProtectionPeriod},
	{TagProtectionStorageMask, AttributeNameProtectionStorageMask},
	{TagQuantumSafe, AttributeNameQuantumSafe},
	{TagRandomNumberGenerator, AttributeNameRandomNumberGenerator},
	{TagRevocationReason, AttributeNameRevocationReason},
	{TagSensitive, AttributeNameSensitive},
	{TagShortUniqueIdentifier, AttributeNameShortUniqueIdentifier},
	{TagState, AttributeNameState},
	{TagUniqueIdentifier, AttributeNameUniqueIdentifier},
	{TagUsageLimits, AttributeNameUsageLimits},
	{TagX_509CertificateIdentifier, AttributeNameX509CertificateIdentifier},
	{TagX_509CertificateIssuer, AttributeNameX509CertificateIssuer},
	{TagX_509CertificateSubject, AttributeNameX509CertificateSubject},
}

// attributeV2Field describes one field of the [Attributes] structure.
type attributeV2Field struct {
	tag   int
	name  AttributeName
	index int
	// multi is true for multi-instance attributes (slices), except for byte strings.
	multi bool
	// v1 is true if the attribute also exists in KMIP 1.x.
	v1 bool
}

// attributesV2Fields indexes the [attributesV2] entries by tag and by name.
type attributesV2Fields struct {
	list   []attributeV2Field
	byTag  map[int]attributeV2Field
	byName map[AttributeName]attributeV2Field
}

var getAttributesV2Fields = sync.OnceValue(func() *attributesV2Fields {
	fields := &attributesV2Fields{
		byTag:  make(map[int]attributeV2Field, len(attributesV2)),
		byName: make(map[AttributeName]attributeV2Field, len(attributesV2)),
	}
	ty := reflect.TypeFor[Attributes]()
	for _, attr := range attributesV2 {
		fld, ok := ty.FieldByName(tagNames[attr.tag])
		if !ok {
			panic("no Attributes field for tag " + tagNames[attr.tag])
		}
		f := attributeV2Field{
			tag:   attr.tag,
			name:  attr.name,
			index: fld.Index[0],
			multi: fld.Type.Kind() == reflect.Slice && fld.Type.Elem().Kind() != reflect.Uint8,
			v1:    slices.Contains(AllAttributeNames, attr.name),
		}
		fields.list = append(fields.list, f)
		fields.byTag[f.tag] = f
		fields.byName[f.name] = f
	}
	return fields
})

func (attrs *Attributes) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	e.Struct(tag, func(e *ttlv.Encoder) {
		v := reflect.ValueOf(attrs).Elem()
		for _, f := range getAttributesV2Fields().list {
			fv := v.Field(f.index)
			if fv.IsNil() {
				continue
			}
			if !f.multi {
				e.TagAny(f.tag, fv.Interface())
				continue
			}
			for i := range fv.Len() {
				e.TagAny(f.tag, fv.Index(i).Addr().Interface())
			}
		}
		for i := range attrs.VendorAttribute {
			e.TagAny(TagAttribute, &attrs.VendorAttribute[i])
		}
		for _, val := range attrs.Unknown {
			val.EncodeTTLV(e)
		}
	})
}

func (attrs *Attributes) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		// Reset the receiver, so that attributes from a previous decoding are not kept.
		*attrs = Attributes{}
		for d.Tag() != 0 {
			if err := attrs.decodeItem(d); err != nil {
				return err
			}
		}
		return nil
	})
}

// decodeItem decodes the next attribute of the structure.
func (attrs *Attributes) decodeItem(d *ttlv.Decoder) error {
	tag := d.Tag()
	if tag == TagAttribute {
		va := VendorAttribute{}
		if err := va.TagDecodeTTLV(d, tag); err != nil {
			return err
		}
		attrs.VendorAttribute = append(attrs.VendorAttribute, va)
		return nil
	}
	f, ok := getAttributesV2Fields().byTag[tag]
	if !ok {
		val := ttlv.Value{}
		if err := val.TagDecodeTTLV(d, tag); err != nil {
			return err
		}
		attrs.Unknown = append(attrs.Unknown, val)
		return nil
	}
	fv := reflect.ValueOf(attrs).Elem().Field(f.index)
	if !f.multi {
		// Decode into a new pointer, or into a new byte string.
		ptr := reflect.New(fv.Type())
		if err := d.TagAny(tag, ptr.Interface()); err != nil {
			return err
		}
		fv.Set(ptr.Elem())
		return nil
	}
	ptr := reflect.New(fv.Type().Elem())
	if err := d.TagAny(tag, ptr.Interface()); err != nil {
		return err
	}
	fv.Set(reflect.Append(fv, ptr.Elem()))
	return nil
}

// TagForAttributeName returns the KMIP 2.0 tag of the attribute with the given KMIP 1.x name.
// It returns false if the attribute does not exist in KMIP 2.0 (ie: deprecated and custom attributes).
func TagForAttributeName(name AttributeName) (int, bool) {
	f, ok := getAttributesV2Fields().byName[name]
	return f.tag, ok
}

// IsV2Only returns true if the attribute exists in KMIP 2.0 but not in KMIP 1.x (ie: Quantum Safe).
func (atn AttributeName) IsV2Only() bool {
	f, ok := getAttributesV2Fields().byName[atn]
	return ok && !f.v1
}

// AttributeNameForTag returns the KMIP 1.x name of the attribute with the given KMIP 2.0 tag.
// It returns false if the tag is not the tag of a known attribute.
func AttributeNameForTag(tag int) (AttributeName, bool) {
	f, ok := getAttributesV2Fields().byTag[tag]
	return f.name, ok
}

// AttributeReferenceForName returns the KMIP 2.0 reference to the attribute with the given KMIP 1.x name.
// The "x-foo" and "y-foo" custom attributes are referenced as vendor attributes with the "x" and "y" vendor identification.
// An error is returned if the attribute does not exist in KMIP 2.0.
func AttributeReferenceForName(name AttributeName) (AttributeReference, error) {
	if name.IsCustom() {
		vendor, attrName, _ := strings.Cut(string(name), "-")
		return AttributeReference{VendorIdentification: vendor, AttributeName: attrName}, nil
	}
	tag, ok := TagForAttributeName(name)
	if !ok {
		return AttributeReference{}, fmt.Errorf("attribute %q does not exist in KMIP 2.0", name)
	}
	return AttributeReference{Tag: tag}, nil
}

// AttributesFromList converts a KMIP 1.x list of attributes into a KMIP 2.0 [Attributes] structure.
// Attribute indexes are discarded. See [Attributes.Set] for the conversion rules.
func AttributesFromList(list []Attribute) (Attributes, error) {
	var attrs Attributes
	for _, attr := range list {
		if err := attrs.Set(attr.AttributeName, attr.AttributeValue); err != nil {
			return Attributes{}, err
		}
	}
	return attrs, nil
}

// Set sets an attribute value using its KMIP 1.x name. The value is appended for multi-instance attributes.
// The "x-foo" and "y-foo" custom attributes are set as vendor attributes with the "x" and "y" vendor identification.
//
// An error is returned if the attribute does not exist in KMIP 2.0, if the value type does not match
// the attribute type, or if a single-instance attribute is already set.
func (attrs *Attributes) Set(name AttributeName, value any) error {
	if name.IsCustom() {
		vendor, attrName, _ := strings.Cut(string(name), "-")
		attrs.VendorAttribute = append(attrs.VendorAttribute, VendorAttribute{VendorIdentification: vendor, AttributeName: attrName, AttributeValue: value})
		return nil
	}
	f, ok := getAttributesV2Fields().byName[name]
	if !ok {
		return fmt.Errorf("attribute %q does not exist in KMIP 2.0", name)
	}
	fv := reflect.ValueOf(attrs).Elem().Field(f.index)
	// Type of the value expected for one instance of the attribute.
	ty := fv.Type()
	if f.multi || ty.Kind() == reflect.Pointer {
		ty = ty.Elem()
	}
	val := reflect.ValueOf(value)
	if !val.IsValid() || !val.Type().AssignableTo(ty) {
		return fmt.Errorf("invalid value type %T for attribute %q, expected %s", value, name, ty)
	}
	switch {
	case f.multi:
		fv.Set(reflect.Append(fv, val))
	case !fv.IsNil():
		return fmt.Errorf("attribute %q cannot have multiple instances", name)
	case fv.Kind() == reflect.Pointer:
		ptr := reflect.New(ty)
		ptr.Elem().Set(val)
		fv.Set(ptr)
	default:
		fv.Set(val)
	}
	return nil
}

// ToList converts the KMIP 2.0 attributes into a KMIP 1.x list of attributes, with no attribute index.
// The vendor attributes with the "x" and "y" vendor identification are converted to "x-" and "y-" custom attributes.
//
// The KMIP 2.0 only attributes, vendor attributes from other vendors, and unknown attributes
// have no KMIP 1.x equivalent and are skipped.
func (attrs *Attributes) ToList() []Attribute {
	var list []Attribute
	v := reflect.ValueOf(attrs).Elem()
	for _, f := range getAttributesV2Fields().list {
		fv := v.Field(f.index)
		switch {
		case !f.v1, fv.IsNil():
		case f.multi:
			for i := range fv.Len() {
				list = append(list, Attribute{AttributeName: f.name, AttributeValue: fv.Index(i).Interface()})
			}
		case fv.Kind() == reflect.Pointer:
			list = append(list, Attribute{AttributeName: f.name, AttributeValue: fv.Elem().Interface()})
		default:
			list = append(list, Attribute{AttributeName: f.name, AttributeValue: fv.Interface()})
		}
	}
	for _, va := range attrs.VendorAttribute {
		if va.VendorIdentification == "x" || va.VendorIdentification == "y" {
			list = append(list, Attribute{AttributeName: AttributeName(va.VendorIdentification + "-" + va.AttributeName), AttributeValue: va.AttributeValue})
		}
	}
	return list
}

package kmip

import (
	"fmt"
	"maps"
	"reflect"
	"strings"

	"github.com/ovh/kmip-go/ttlv"
)

// Attributes is the KMIP 2.0 attributes structure. It replaces the KMIP 1.x [TemplateAttribute] and list of [Attribute].
// It's used under the Attributes tag, but also under the Common Attributes, Private Key Attributes
// and Public Key Attributes tags.
//
// The attributes are the same as in KMIP 1.x, but each of them is encoded with its own tag instead of its name.
type Attributes struct {
	// Attribute holds the standard attributes. The attribute indexes do not exist in KMIP 2.0, and are ignored.
	//
	// Encoding panics if an attribute does not exist in KMIP 2.0, as it has no tag: the KMIP 1.x custom attributes
	// ("x-foo" and "y-foo"), which must be added to VendorAttribute instead, and the attributes removed in KMIP 2.0
	// (ie: Operation Policy Name). [AttributeReferenceForName] returns an error for them.
	Attribute []Attribute
	// VendorAttribute holds the vendor specific attributes.
	VendorAttribute []VendorAttribute
	// Unknown holds the decoded attributes whose tag is unknown, as is.
	Unknown []ttlv.Value
}

func (attrs *Attributes) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	e.Struct(tag, func(e *ttlv.Encoder) {
		for _, attr := range attrs.Attribute {
			attrTag, ok := attrTags[attr.AttributeName]
			if !ok {
				panic(fmt.Sprintf("attribute %q does not exist in KMIP 2.0", attr.AttributeName))
			}
			e.TagAny(attrTag, attr.AttributeValue)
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
		if err := d.TagAny(tag, &va); err != nil {
			return err
		}
		attrs.VendorAttribute = append(attrs.VendorAttribute, va)
		return nil
	}
	name, ok := AttributeNameForTag(tag)
	if !ok {
		val := ttlv.Value{}
		if err := val.DecodeTTLV(d); err != nil {
			return err
		}
		attrs.Unknown = append(attrs.Unknown, val)
		return nil
	}
	ty, ok := attrTypesV2[name]
	if !ok {
		ty = attrTypes[name]
	}
	value := reflect.New(ty)
	if err := d.TagAny(tag, value.Interface()); err != nil {
		return err
	}
	attrs.Attribute = append(attrs.Attribute, Attribute{AttributeName: name, AttributeValue: value.Elem().Interface()})
	return nil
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
	//
	// Like for the KMIP 1.x custom attributes, typed enumerations and bitmasks cannot be decoded from JSON and XML,
	// where they are encoded with their names. Use a [ttlv.Value] holding a [ttlv.Enum] or an int32 instead.
	AttributeValue any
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
			if err := val.DecodeTTLV(d); err != nil {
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
	// See [AttributeReferenceForName] and [AttributeNameForTag].
	Tag int
	// VendorIdentification and AttributeName reference a vendor attribute.
	VendorIdentification string
	AttributeName        string
}

// attributeReferenceTag is the enumeration type of the references to the standard attributes.
type attributeReferenceTag uint32

func (ref *AttributeReference) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	if ref.VendorIdentification == "" && ref.AttributeName == "" {
		//nolint:gosec // tags are 3 bytes long.
		e.Enum(TagAttributeReference, tag, uint32(ref.Tag))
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
		v, err := d.Enum(TagAttributeReference, tag)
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

// AttributeReferenceForName returns the KMIP 2.0 reference to the attribute with the given name.
// An error is returned if the attribute does not exist in KMIP 2.0, like the KMIP 1.x custom attributes
// ("x-foo" and "y-foo"): a vendor attribute is referenced with an [AttributeReference] holding its vendor identification.
func AttributeReferenceForName(name AttributeName) (AttributeReference, error) {
	tag, ok := attrTags[name]
	if !ok {
		return AttributeReference{}, fmt.Errorf("attribute %q does not exist in KMIP 2.0", name)
	}
	return AttributeReference{Tag: tag}, nil
}

// AttributeNameForTag returns the name of the attribute with the given KMIP 2.0 tag.
// It returns false if the tag is not the tag of a known attribute.
func AttributeNameForTag(tag int) (AttributeName, bool) {
	name, ok := attrNames[tag]
	return name, ok
}

// attrTags and attrNames map the names of the attributes existing in KMIP 2.0 to their tags, and conversely.
var attrTags, attrNames = buildAttributeTags()

// buildAttributeTags finds the tags of the known attributes. The name of a tag is the name of the attribute,
// without the spaces, and with the other special characters replaced by an underscore.
func buildAttributeTags() (map[AttributeName]int, map[int]AttributeName) {
	tagsByName := make(map[string]int, len(tagNames))
	for tag, name := range tagNames {
		tagsByName[name] = tag
	}
	normalizer := strings.NewReplacer(" ", "", ".", "_", "#", "_")

	types := maps.Clone(attrTypes)
	maps.Copy(types, attrTypesV2)
	tags := make(map[AttributeName]int, len(types))
	names := make(map[int]AttributeName, len(types))
	for name := range types {
		switch name {
		case AttributeNameOperationPolicyName, AttributeNameCertificateIdentifier,
			AttributeNameCertificateSubject, AttributeNameCertificateIssuer:
			// Removed in KMIP 2.0.
			continue
		}
		tag, ok := tagsByName[normalizer.Replace(string(name))]
		if !ok {
			panic(fmt.Sprintf("no tag for the attribute %q", name))
		}
		tags[name] = tag
		names[tag] = name
	}
	return tags, names
}

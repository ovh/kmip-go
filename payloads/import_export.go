package payloads

import (
	"errors"

	"github.com/ovh/kmip-go"
	"github.com/ovh/kmip-go/ttlv"
)

// init registers the Import and Export operation payloads with the KMIP package.
func init() {
	kmip.RegisterOperationPayload[ImportRequestPayload, ImportResponsePayload](kmip.OperationImport)
	kmip.RegisterOperationPayload[ExportRequestPayload, ExportResponsePayload](kmip.OperationExport)
}

// This operation requests the server to Import a Managed Object specified by its Unique Identifier.
// The request specifies the object being imported and all the attributes to be assigned to the object.
// The attribute rules for each attribute for “Initially set by” and “When implicitly set” SHALL NOT be enforced as all attributes
// MUST be set to the supplied values rather than any server generated values.
//
// Special authentication and authorization SHOULD be enforced to perform this request.
// Only the object owner or an authorized security officer SHOULD be allowed to issue this request.
//
// The response contains the Unique Identifier provided in the request or assigned by the server.
// The server SHALL copy the Unique Identifier returned by this operations into the ID Placeholder variable.
type ImportRequestPayload struct {
	// The Unique Identifier of the object to be imported.
	UniqueIdentifier string
	// KMIP 2.0. Determines the type of object being imported.
	// In KMIP 1.x, the object type is given by the Object Type attribute.
	ObjectType kmip.ObjectType `ttlv:",omitempty,version=v2.0.."`
	// A Boolean.  If specified and true then any existing object with the same Unique Identifier SHALL be replaced by this operation.
	// If absent or false then the operation SHALL fail if there is an existing object with the same Unique Identifier.
	ReplaceExisting bool `ttlv:",omitempty"`
	// If Not Wrapped then the server SHALL unwrap the object before storing it, and return an error if the wrapping key is not available.
	// Otherwise the server SHALL store the object as provided.
	KeyWrapType kmip.KeyWrapType `ttlv:",omitempty"`
	// All of the object’s Attributes.
	//
	// KMIP 1.x only, replaced by Attributes in KMIP 2.0.
	Attribute []kmip.Attribute `ttlv:",version=..v1.4"`
	// KMIP 2.0. All of the object’s Attributes.
	Attributes *kmip.Attributes `ttlv:",version=v2.0.."`
	// The object value being imported, in the same manner as the Register operation.
	Object kmip.Object
}

func (pl *ImportRequestPayload) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		// Reset the receiver, so that the optional fields from a previous decoding are not kept.
		*pl = ImportRequestPayload{}
		if err := d.TagAny(kmip.TagUniqueIdentifier, &pl.UniqueIdentifier); err != nil {
			return err
		}

		if err := d.Opt(kmip.TagObjectType, &pl.ObjectType); err != nil {
			return err
		}

		if err := d.Opt(kmip.TagReplaceExisting, &pl.ReplaceExisting); err != nil {
			return err
		}

		if err := d.Opt(kmip.TagKeyWrapType, &pl.KeyWrapType); err != nil {
			return err
		}

		objType, err := pl.decodeAttributes(d)
		if err != nil {
			return err
		}

		if pl.Object, err = kmip.NewObjectForType(objType); err != nil {
			return err
		}
		return d.Any(&pl.Object)
	})
}

// decodeAttributes decodes the object's attributes, and returns the type of the object being imported.
// In KMIP 1.x, the object type is given by the Object Type attribute.
// Without protocol version, the attributes may be in any of the two forms, or in both.
func (pl *ImportRequestPayload) decodeAttributes(d *ttlv.Decoder) (kmip.ObjectType, error) {
	isV1, isV2 := d.VersionIn(nil, kmip.V1_4), d.VersionIn(kmip.V2_0, nil)
	if isV1 {
		if err := d.Any(&pl.Attribute); err != nil {
			return 0, err
		}
	}
	if isV2 {
		if err := d.TagAny(kmip.TagAttributes, &pl.Attributes); err != nil {
			return 0, err
		}
		if !isV1 || pl.ObjectType != 0 {
			return pl.ObjectType, nil
		}
	}
	for i := range pl.Attribute {
		if pl.Attribute[i].AttributeName == kmip.AttributeNameObjectType {
			if objType, ok := pl.Attribute[i].AttributeValue.(kmip.ObjectType); ok {
				return objType, nil
			}
		}
	}
	return 0, errors.New("object type attribute not found in import request")
}

// Operation returns the operation type for the ImportRequestPayload.
func (a *ImportRequestPayload) Operation() kmip.Operation {
	return kmip.OperationImport
}

// Response for the Import operation.
type ImportResponsePayload struct {
	// The Unique Identifier of the object.
	UniqueIdentifier string
}

// Operation returns the operation type for the ImportResponsePayload.
func (a *ImportResponsePayload) Operation() kmip.Operation {
	return kmip.OperationImport
}

// This operation requests that the server returns a Managed Object specified by its Unique Identifier, together with its attributes.
//
// The Key Format Type, Key Wrap Type, Key Compression Type and Key Wrapping Specification SHALL have the same semantics as for the Get operation.
// If the Managed Object has been Destroyed then the key material for the specified managed object SHALL not be returned in the response.
//
// The server SHALL copy the Unique Identifier returned by this operations into the ID Placeholder variable.
// Special authentication and authorization SHOULD be enforced to perform this request.
//
// Only the object owner or an authorized security officer SHOULD be allowed to issue this request.
type ExportRequestPayload struct {
	// Determines the object being requested. If omitted, then the IDPlaceholder value is used by the server as the Unique Identifier.
	UniqueIdentifier string `ttlv:",omitempty"`
	// Determines the key format type to be returned.
	KeyFormatType kmip.KeyFormatType `ttlv:",omitempty"`
	// Determines the Key Wrap Type of the returned key value.
	KeyWrapType kmip.KeyWrapType `ttlv:",omitempty"`
	// Determines the compression method for elliptic curve public keys.
	KeyCompressionType kmip.KeyCompressionType `ttlv:",omitempty"`
	// Specifies keys and other information for wrapping the returned object.
	KeyWrappingSpecification *kmip.KeyWrappingSpecification `ttlv:",omitempty"`
}

// Operation returns the operation type for the ExportRequestPayload.
func (a *ExportRequestPayload) Operation() kmip.Operation {
	return kmip.OperationExport
}

// Response for the Export operation.
type ExportResponsePayload struct {
	// Type of object.
	ObjectType kmip.ObjectType
	// The Unique Identifier of the object.
	UniqueIdentifier string
	// All of the object’s Attributes.
	//
	// KMIP 1.x only, replaced by Attributes in KMIP 2.0.
	Attribute []kmip.Attribute `ttlv:",version=..v1.4"`
	// KMIP 2.0. All of the object’s Attributes.
	Attributes *kmip.Attributes `ttlv:",version=v2.0.."`
	// The object value being returned, in the same manner as the Get operation.
	Object kmip.Object
}

// Operation returns the operation type for the ExportResponsePayload.
func (a *ExportResponsePayload) Operation() kmip.Operation {
	return kmip.OperationExport
}

func (pl *ExportResponsePayload) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		// Reset the receiver, so that the attributes from a previous decoding are not kept.
		*pl = ExportResponsePayload{}
		if err := d.Any(&pl.ObjectType); err != nil {
			return err
		}
		if err := d.TagAny(kmip.TagUniqueIdentifier, &pl.UniqueIdentifier); err != nil {
			return err
		}
		// Without protocol version, the attributes may be in any of the two forms, or in both.
		if d.VersionIn(nil, kmip.V1_4) {
			if err := d.Any(&pl.Attribute); err != nil {
				return err
			}
		}
		if d.VersionIn(kmip.V2_0, nil) {
			if err := d.TagAny(kmip.TagAttributes, &pl.Attributes); err != nil {
				return err
			}
		}

		var err error
		if pl.Object, err = kmip.NewObjectForType(pl.ObjectType); err != nil {
			return err
		}
		return d.Any(&pl.Object)
	})
}

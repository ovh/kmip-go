package kmip

import (
	"fmt"

	"github.com/ovh/kmip-go/ttlv"
)

type ProtocolVersion struct {
	ProtocolVersionMajor int32
	ProtocolVersionMinor int32
}

func (v ProtocolVersion) Major() int {
	return int(v.ProtocolVersionMajor)
}

func (v ProtocolVersion) Minor() int {
	return int(v.ProtocolVersionMinor)
}

func (pv ProtocolVersion) String() string {
	return fmt.Sprintf("%d.%d", pv.ProtocolVersionMajor, pv.ProtocolVersionMinor)
}

type CredentialValue struct {
	UserPassword *CredentialValueUserPassword
	Device       *CredentialValueDevice
	Attestation  *CredentialValueAttestation
}

func (cred *CredentialValue) TagEncodeTTLV(e *ttlv.Encoder, tag int) {
	e.TagAny(tag, cred.UserPassword)
	e.TagAny(tag, cred.Device)
	e.TagAny(tag, cred.Attestation)
}

func (cred *CredentialValue) decode(d *ttlv.Decoder, tag int, cType CredentialType) error {
	switch cType {
	case CredentialTypeUsernameAndPassword:
		return d.TagAny(tag, &cred.UserPassword)
	case CredentialTypeDevice:
		return d.TagAny(tag, &cred.Device)
	case CredentialTypeAttestation:
		return d.TagAny(tag, &cred.Attestation)
	}
	return fmt.Errorf("Unsupported credential type %X", cType)
}

type CredentialValueUserPassword struct {
	Username string
	Password string `ttlv:",omitempty"`
}

type CredentialValueDevice struct {
	DeviceSerialNumber string `ttlv:",omitempty"`
	Password           string `ttlv:",omitempty"`
	DeviceIdentifier   string `ttlv:",omitempty"`
	NetworkIdentifier  string `ttlv:",omitempty"`
	MachineIdentifier  string `ttlv:",omitempty"`
	MediaIdentifier    string `ttlv:",omitempty"`
}

type CredentialValueAttestation struct {
	Nonce                  Nonce
	AttestationType        AttestationType
	AttestationMeasurement []byte `ttlv:",omitempty"`
	AttestationAssertion   []byte `ttlv:",omitempty"`
}

type Credential struct {
	CredentialType  CredentialType
	CredentialValue CredentialValue
}

func (kb *Credential) TagDecodeTTLV(d *ttlv.Decoder, tag int) error {
	return d.Struct(tag, func(d *ttlv.Decoder) error {
		if err := d.Any(&kb.CredentialType); err != nil {
			return err
		}
		return kb.CredentialValue.decode(d, TagCredentialValue, kb.CredentialType)
	})
}

type Authentication struct {
	Credential Credential
	// Starting from KMIP 1.2, Credential can be repeated
	AdditionalCredential []Credential `ttlv:",version=v1.2.."`
}

type RevocationReason struct {
	RevocationReasonCode RevocationReasonCode `ttlv:",omitempty"`
	RevocationMessage    string               `ttlv:",omitempty"`
}

type MessageExtension struct {
	VendorIdentification string
	CriticalityIndicator bool
	VendorExtension      ttlv.Struct
}

type CryptographicParameters struct {
	BlockCipherMode  BlockCipherMode  `ttlv:",omitempty"`
	PaddingMethod    PaddingMethod    `ttlv:",omitempty"`
	HashingAlgorithm HashingAlgorithm `ttlv:",omitempty"`
	KeyRoleType      KeyRoleType      `ttlv:",omitempty"`

	DigitalSignatureAlgorithm DigitalSignatureAlgorithm `ttlv:",omitempty,version=v1.2.."`
	CryptographicAlgorithm    CryptographicAlgorithm    `ttlv:",omitempty,version=v1.2.."`
	RandomIV                  *bool                     `ttlv:",version=v1.2.."`
	IVLength                  int32                     `ttlv:",omitempty,version=v1.2.."`
	TagLength                 int32                     `ttlv:",omitempty,version=v1.2.."`
	FixedFieldLength          int32                     `ttlv:",omitempty,version=v1.2.."`
	InvocationFieldLength     int32                     `ttlv:",omitempty,version=v1.2.."`
	CounterLength             int32                     `ttlv:",omitempty,version=v1.2.."`
	InitialCounterValue       *int32                    `ttlv:",version=v1.2.."`

	SaltLength                    *int32           `ttlv:",version=v1.4.."`
	MaskGenerator                 MaskGenerator    `ttlv:",omitempty,version=v1.4.."`
	MaskGeneratorHashingAlgorithm HashingAlgorithm `ttlv:",omitempty,version=v1.4.."`
	PSource                       []byte           `ttlv:",omitempty,version=v1.4.."`
	TrailerField                  *int32           `ttlv:",version=v1.4.."`
}

type CryptographicDomainParameters struct {
	Qlength          int32            `ttlv:",omitempty"`
	RecommendedCurve RecommendedCurve `ttlv:",omitempty"`
}

type KeyWrappingSpecification struct {
	WrappingMethod             WrappingMethod
	EncryptionKeyInformation   *EncryptionKeyInformation
	MACSignatureKeyInformation *MACSignatureKeyInformation
	AttributeName              []AttributeName
	EncodingOption             EncodingOption `ttlv:",omitempty,version=v1.1.."`
}

type Link struct {
	LinkType               LinkType `ttlv:",omitempty"`
	LinkedObjectIdentifier string   `ttlv:",omitempty"`
}

type Digest struct {
	HashingAlgorithm HashingAlgorithm
	DigestValue      []byte
	KeyFormatType    KeyFormatType `ttlv:",omitempty,version=v1.1.."`
}

// Deprecated: deprecated as of kmip 1.1.
type CertificateIdentifier struct {
	Issuer       string `ttlv:",omitempty"`
	SerialNumber string `ttlv:",omitempty"`
}

// Deprecated: deprecated as of kmip 1.1.
type CertificateSubject struct {
	CertificateSubjectDistinguishedName string `ttlv:",omitempty"`
	CertificateSubjectAlternativeName   []string
}

// Deprecated: deprecated as of kmip 1.1.
type CertificateIssuer struct {
	CertificateIssuerDistinguishedName string `ttlv:",omitempty"`
	CertificateIssuerAlternativeName   []string
}

type ApplicationSpecificInformation struct {
	ApplicationNamespace string `ttlv:",omitempty"`
	ApplicationData      string `ttlv:",omitempty"` //TODO: Optional since kmip 1.3, not before.
}

type UsageLimits struct {
	UsageLimitsTotal int64
	UsageLimitsCount *int64
	UsageLimitsUnit  UsageLimitsUnit `ttlv:",omitempty"`
}

func (ul UsageLimits) Equals(other *UsageLimits) bool {
	return other != nil &&
		other.UsageLimitsTotal == ul.UsageLimitsTotal &&
		other.UsageLimitsUnit == ul.UsageLimitsUnit &&
		(other.UsageLimitsCount == nil && ul.UsageLimitsCount == nil ||
			other.UsageLimitsCount != nil && ul.UsageLimitsCount != nil &&
				*other.UsageLimitsCount == *ul.UsageLimitsCount)
}

// KMIP 1.1.

type ExtensionInformation struct {
	ExtensionName string
	ExtensionTag  int32 `ttlv:",omitempty"`
	// Extension Type is an integer in KMIP 1.x.
	ExtensionType int32 `ttlv:",omitempty,version=..v1.4"`
	// Extension Type is an Item Type enumeration as of KMIP 2.0.
	ExtensionTypeV2 ItemType `ttlv:"ExtensionType,omitempty,version=v2.0.."`

	// KMIP 2.0.
	ExtensionEnumeration        int32  `ttlv:",omitempty,version=v2.0.."`
	ExtensionAttribute          *bool  `ttlv:",version=v2.0.."`
	ExtensionParentStructureTag int32  `ttlv:",omitempty,version=v2.0.."`
	ExtensionDescription        string `ttlv:",omitempty,version=v2.0.."`
}

type X_509CertificateIdentifier struct {
	IssuerDistinguishedName []byte `ttlv:",omitempty"`
	CertificateSerialNumber []byte `ttlv:",omitempty"`
}

type X_509CertificateSubject struct {
	SubjectDistinguishedName []byte `ttlv:",omitempty"`
	SubjectAlternativeName   [][]byte
}

type X_509CertificateIssuer struct {
	IssuerDistinguishedName []byte `ttlv:",omitempty"`
	IssuerAlternativeName   [][]byte
}

// KMIP 1.2.

type Nonce struct {
	NonceID    []byte
	NonceValue []byte
}

type AlternativeName struct {
	AlternativeNameValue string              `ttlv:",omitempty"`
	AlternativeNameType  AlternativeNameType `ttlv:",omitempty"`
}

type KeyValueLocation struct {
	KeyValueLocationValue string               `ttlv:",omitempty"`
	KeyValueLocationType  KeyValueLocationType `ttlv:",omitempty"`
}

// KMIP 1.3.

type RNGParameters struct {
	RNGAlgorithm           RNGAlgorithm           `ttlv:",omitempty"`
	CryptographicAlgorithm CryptographicAlgorithm `ttlv:",omitempty"`
	CryptographicLength    int32                  `ttlv:",omitempty"`
	HashingAlgorithm       HashingAlgorithm       `ttlv:",omitempty"`
	DRBGAlgorithm          DRBGAlgorithm          `ttlv:",omitempty"`
	RecommendedCurve       RecommendedCurve       `ttlv:",omitempty"`
	FIPS186Variation       FIPS186Variation       `ttlv:",omitempty"`
	PredictionResistance   *bool
}

type ProfileInformation struct {
	ProfileName ProfileName
	// KMIP 2.0.
	ProfileVersion *ProfileVersion `ttlv:",version=v2.0.."`
	ServerURI      string          `ttlv:",omitempty"`
	ServerPort     int32           `ttlv:",omitempty"`
}

type ValidationInformation struct {
	ValidationAuthorityType         ValidationAuthorityType
	ValidationAuthorityCountry      string `ttlv:",omitempty"`
	ValidationAuthorityURI          string `ttlv:",omitempty"`
	ValidationVersionMajor          int32
	ValidationVersionMinor          *int32
	ValidationType                  ValidationType
	ValidationLevel                 int32
	ValidationCertificateIdentifier string `ttlv:",omitempty"`
	ValidationCertificateURI        string `ttlv:",omitempty"`
	ValidationVendorURI             string `ttlv:",omitempty"`
	ValidationProfile               []string
}

type CapabilityInformation struct {
	StreamingCapability     *bool
	AsynchronousCapability  *bool
	AttestationCapability   *bool
	BatchUndoCapability     *bool              `ttlv:",version=v1.4.."`
	BatchContinueCapability *bool              `ttlv:",version=v1.4.."`
	UnwrapMode              UnwrapMode         `ttlv:",omitempty"`
	DestroyAction           DestroyAction      `ttlv:",omitempty"`
	ShreddingAlgorithm      ShreddingAlgorithm `ttlv:",omitempty"`
	RNGMode                 RNGMode            `ttlv:",omitempty"`
	// KMIP 2.0.
	QuantumSafeCapability *bool `ttlv:",version=v2.0.."`
}

// DerivationParameters contains the parameters needed by the specified derivation method.
type DerivationParameters struct {
	// The Cryptographic Parameters corresponding to the particular cryptographic method requested.
	// Optional, depends on the derivation method.
	CryptographicParameters *CryptographicParameters `ttlv:",omitempty"`
	// The initialization vector, counter or nonce to be used.
	// Depends on PRF and mode of operation: empty IV is assumed if not provided.
	InitializationVector []byte `ttlv:",omitempty"`
	// The data to be used as the input to the key derivation function.
	// Required unless the Unique Identifier of a Secret Data object is provided.
	DerivationData []byte `ttlv:",omitempty"`
	// The Salt to be used in key derivation functions that support salt (e.g., PBKDF2).
	Salt []byte `ttlv:",omitempty"`
	// The number of iterations to be performed for key derivation functions that support iteration count.
	IterationCount int32 `ttlv:",omitempty"`
}

// KMIP 2.0.

// ProtectionStorageMasks is an ordered collection of Protection Storage Mask selections acceptable to the client.
// The server MAY use any of them, but SHALL return an error if none can be satisfied in its entirety (all bits match).
type ProtectionStorageMasks struct {
	ProtectionStorageMask []ProtectionStorageMask
}

// ProfileVersion is the version of a profile.
type ProfileVersion struct {
	ProfileVersionMajor int32
	ProfileVersionMinor int32
}

// DefaultsInformation holds the values that the server will use if the client omits them in factory operations requests.
type DefaultsInformation struct {
	ObjectDefaults []ObjectDefaults
}

// ObjectDefaults holds the attributes and their values the server will use by default for an object type.
type ObjectDefaults struct {
	ObjectType ObjectType
	Attributes Attributes
}

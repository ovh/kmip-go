package kmip

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/ovh/kmip-go/ttlv"

	"github.com/stretchr/testify/require"
)

func TestObjectTypes(t *testing.T) {
	for ot := range objectTypes {
		t.Run(ttlv.EnumStr(ot), func(t *testing.T) {
			obj, err := NewObjectForType(ot)
			require.NoError(t, err)
			require.Equal(t, ot, obj.ObjectType())
		})
	}
	t.Run("invalid", func(t *testing.T) {
		obj, err := NewObjectForType(ObjectType(999))
		require.Error(t, err)
		require.Nil(t, obj)
	})
}

type CustomObject struct{}

func (o *CustomObject) ObjectType() ObjectType {
	return ObjectType(100)
}

func TestObject(t *testing.T) {
	RegisterObject(ObjectType(100), &CustomObject{})

	t.Run("custom", func(t *testing.T) {
		obj, err := NewObjectForType(ObjectType(100))
		require.NoError(t, err)
		require.Equal(t, ObjectType(100), obj.ObjectType())
	})
}

func TestKeyBlock_NilKeyValue(t *testing.T) {
	t.Run("nil-KeyValue", func(t *testing.T) {
		kb := KeyBlock{KeyFormatType: KeyFormatTypeRaw}
		require.NotPanics(t, func() {
			mat, err := kb.GetMaterial()
			require.Error(t, err)
			require.Zero(t, mat)
		})
		require.NotPanics(t, func() {
			b, err := kb.GetBytes()
			require.Error(t, err)
			require.Nil(t, b)
		})
		require.NotPanics(t, func() {
			require.Nil(t, kb.GetAttributes())
		})
	})
	t.Run("nil-Plain", func(t *testing.T) {
		kb := KeyBlock{KeyFormatType: KeyFormatTypeRaw, KeyValue: &KeyValue{}}
		require.NotPanics(t, func() {
			mat, err := kb.GetMaterial()
			require.Error(t, err)
			require.Zero(t, mat)
		})
		require.NotPanics(t, func() {
			b, err := kb.GetBytes()
			require.Error(t, err)
			require.Nil(t, b)
		})
		require.NotPanics(t, func() {
			require.Nil(t, kb.GetAttributes())
		})
	})
}

func TestNewObjectForVersion(t *testing.T) {
	obj, err := NewObjectForVersion(ObjectTypeTemplate, V1_4)
	require.NoError(t, err)
	require.IsType(t, &Template{}, obj)

	_, err = NewObjectForVersion(ObjectTypeTemplate, V2_0)
	require.Error(t, err)

	obj, err = NewObjectForVersion(ObjectTypeSymmetricKey, V2_0)
	require.NoError(t, err)
	require.IsType(t, &SymmetricKey{}, obj)

	_, err = NewObjectForVersion(ObjectTypePGPKey, V1_1)
	require.Error(t, err)

	obj, err = NewObjectForVersion(ObjectTypePGPKey, V1_2)
	require.NoError(t, err)
	require.IsType(t, &PGPKey{}, obj)

	obj, err = NewObjectForVersion(ObjectTypePGPKey, V2_0)
	require.NoError(t, err)
	require.IsType(t, &PGPKey{}, obj)

	// The Certificate Request object has been added in KMIP 2.0, even if its implementation is registered.
	RegisterObject(ObjectTypeCertificateRequest, &certificateRequestStub{})
	t.Cleanup(func() { delete(objectTypes, ObjectTypeCertificateRequest) })

	_, err = NewObjectForVersion(ObjectTypeCertificateRequest, V1_4)
	require.ErrorContains(t, err, "not supported in KMIP 1.4")

	obj, err = NewObjectForVersion(ObjectTypeCertificateRequest, V2_0)
	require.NoError(t, err)
	require.IsType(t, &certificateRequestStub{}, obj)
}

type certificateRequestStub struct{}

func (*certificateRequestStub) ObjectType() ObjectType { return ObjectTypeCertificateRequest }

func TestPlainKeyValue_Attributes(t *testing.T) {
	key := SymmetricKey{KeyBlock: KeyBlock{
		KeyFormatType: KeyFormatTypeRaw,
		KeyValue: &KeyValue{Plain: &PlainKeyValue{
			KeyMaterial: KeyMaterial{Bytes: &[]byte{0x01, 0x02}},
			Attribute:   []Attribute{{AttributeName: AttributeNameCryptographicLength, AttributeValue: int32(16)}},
			Attributes:  &Attributes{CryptographicLength: ptrTo[int32](16)},
		}},
	}}

	for _, tc := range []struct {
		name    string
		version ProtocolVersion
		want    PlainKeyValue
	}{
		{"v1.4", V1_4, PlainKeyValue{KeyMaterial: key.KeyBlock.KeyValue.Plain.KeyMaterial, Attribute: key.KeyBlock.KeyValue.Plain.Attribute}},
		{"v2.0", V2_0, PlainKeyValue{KeyMaterial: key.KeyBlock.KeyValue.Plain.KeyMaterial, Attributes: key.KeyBlock.KeyValue.Plain.Attributes}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc := ttlv.NewTTLVEncoder()
			enc.SetVersion(tc.version)
			enc.Any(&key)

			got := SymmetricKey{}
			require.NoError(t, ttlv.UnmarshalTTLV(enc.Bytes(), &got))
			require.Equal(t, tc.want, *got.KeyBlock.KeyValue.Plain)
			// GetAttributes only returns the KMIP 1.x attributes.
			require.Equal(t, tc.want.Attribute, got.KeyBlock.GetAttributes())
		})
	}
}

func TestSecretData_Data(t *testing.T) {
	t.Run("raw", func(t *testing.T) {
		data := []byte("foobar")
		secret := SecretData{SecretDataType: SecretDataTypePassword, KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeRaw,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{Bytes: &data}}},
		}}
		s, err := secret.Data()
		require.NoError(t, err)
		require.EqualValues(t, data, s)
	})
	t.Run("opaque", func(t *testing.T) {
		data := []byte("foobar")
		secret := SecretData{SecretDataType: SecretDataTypePassword, KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeOpaque,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{Bytes: &data}}},
		}}
		s, err := secret.Data()
		require.NoError(t, err)
		require.EqualValues(t, data, s)
	})
	t.Run("invalid", func(t *testing.T) {
		data := []byte("foobar")
		secret := SecretData{SecretDataType: SecretDataTypePassword, KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypePKCS_1,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{Bytes: &data}}},
		}}
		s, err := secret.Data()
		require.Error(t, err)
		require.Nil(t, s)
	})
}

func TestCertificate_X509Certificate(t *testing.T) {
	caTpl := x509.Certificate{
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SerialNumber: big.NewInt(2),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotAfter:     time.Now().AddDate(1, 0, 0),
	}

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &caTpl, &caTpl, k.Public(), k)
	require.NoError(t, err)
	t.Run("valid", func(t *testing.T) {
		cert := Certificate{CertificateType: CertificateTypeX_509, CertificateValue: der}
		xcert, err := cert.X509Certificate()
		require.NoError(t, err)
		require.EqualValues(t, caTpl.SerialNumber, xcert.SerialNumber)
		require.EqualValues(t, der, xcert.Raw)
		pemData, err := cert.PemCertificate()
		require.NoError(t, err)
		pemBlock, _ := pem.Decode([]byte(pemData))
		require.Equal(t, "CERTIFICATE", pemBlock.Type)
		require.EqualValues(t, der, pemBlock.Bytes)
	})

	t.Run("invalid-data", func(t *testing.T) {
		cert := Certificate{CertificateType: CertificateTypeX_509, CertificateValue: []byte{1, 2, 3}}
		xcert, err := cert.X509Certificate()
		require.Error(t, err)
		require.Nil(t, xcert)
		pemData, err := cert.PemCertificate()
		require.Error(t, err)
		require.Empty(t, pemData)
	})

	t.Run("invalid-type", func(t *testing.T) {
		cert := Certificate{CertificateType: CertificateTypePGP, CertificateValue: der}
		xcert, err := cert.X509Certificate()
		require.Error(t, err)
		require.Nil(t, xcert)
		pemData, err := cert.PemCertificate()
		require.Error(t, err)
		require.Empty(t, pemData)
	})
}

func TestSymmetricKey_KeyMaterial(t *testing.T) {
	data := make([]byte, 32)
	_, _ = rand.Read(data)
	t.Run("raw", func(t *testing.T) {
		key := SymmetricKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeRaw,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{Bytes: &data}}},
		}}
		mat, err := key.KeyMaterial()
		require.NoError(t, err)
		require.EqualValues(t, data, mat)
	})

	t.Run("transparent", func(t *testing.T) {
		key := SymmetricKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeTransparentSymmetricKey,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{TransparentSymmetricKey: &TransparentSymmetricKey{Key: data}}}},
		}}
		mat, err := key.KeyMaterial()
		require.NoError(t, err)
		require.EqualValues(t, data, mat)
	})
	t.Run("transparent-nil", func(t *testing.T) {
		key := SymmetricKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeTransparentSymmetricKey,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{TransparentSymmetricKey: nil}}},
		}}
		mat, err := key.KeyMaterial()
		require.Error(t, err)
		require.Nil(t, mat)
	})
	t.Run("transparent-nil-material", func(t *testing.T) {
		key := SymmetricKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeTransparentSymmetricKey,
			KeyValue:      &KeyValue{Plain: nil},
		}}
		mat, err := key.KeyMaterial()
		require.Error(t, err)
		require.Nil(t, mat)
	})
	t.Run("invalid-format", func(t *testing.T) {
		key := SymmetricKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypePKCS_1,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{Bytes: &data}}},
		}}
		mat, err := key.KeyMaterial()
		require.Error(t, err)
		require.Nil(t, mat)
	})
}

func TestPublicKey_RSA(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	t.Run("pkcs1", func(t *testing.T) {
		der := x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)
		pkey := PublicKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypePKCS_1,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{
				KeyMaterial: KeyMaterial{Bytes: &der},
			}},
		}}
		pub, err := pkey.RSA()
		require.NoError(t, err)
		require.EqualValues(t, &rsaKey.PublicKey, pub)
		cryptoKey, err := pkey.CryptoPublicKey()
		require.NoError(t, err)
		require.EqualValues(t, rsaKey.Public(), cryptoKey)
	})

	t.Run("spki", func(t *testing.T) {
		der, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
		pkey := PublicKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeX_509,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{
				KeyMaterial: KeyMaterial{Bytes: &der},
			}},
		}}
		pub, err := pkey.RSA()
		require.NoError(t, err)
		require.EqualValues(t, &rsaKey.PublicKey, pub)
		cryptoKey, err := pkey.CryptoPublicKey()
		require.NoError(t, err)
		require.EqualValues(t, rsaKey.Public(), cryptoKey)
	})

	t.Run("transparent", func(t *testing.T) {
		pkey := PublicKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeTransparentRSAPublicKey,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{TransparentRSAPublicKey: &TransparentRSAPublicKey{
				Modulus:        *rsaKey.N,
				PublicExponent: *big.NewInt(int64(rsaKey.E)),
			}}}},
		}}
		pub, err := pkey.RSA()
		require.NoError(t, err)
		require.EqualValues(t, &rsaKey.PublicKey, pub)
		cryptoKey, err := pkey.CryptoPublicKey()
		require.NoError(t, err)
		require.EqualValues(t, rsaKey.Public(), cryptoKey)
	})
}

func TestPublicKey_ECDSA(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t.Run("spki", func(t *testing.T) {
		der, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		pkey := PublicKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeX_509,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{
				KeyMaterial: KeyMaterial{Bytes: &der},
			}},
		}}
		pub, err := pkey.ECDSA()
		require.NoError(t, err)
		require.EqualValues(t, &ecKey.PublicKey, pub)
		cryptoKey, err := pkey.CryptoPublicKey()
		require.NoError(t, err)
		require.EqualValues(t, ecKey.Public(), cryptoKey)
	})

	t.Run("transparent-uncompressed", func(t *testing.T) {
		comp := KeyCompressionTypeECPublicKeyTypeUncompressed
		pkey := PublicKey{KeyBlock: KeyBlock{
			KeyFormatType:      KeyFormatTypeTransparentECDSAPublicKey,
			KeyCompressionType: comp,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{TransparentECDSAPublicKey: &TransparentECDSAPublicKey{
				RecommendedCurve: RecommendedCurveP_256,
				//nolint:staticcheck // We need this function compute ECDSA public key
				QString: elliptic.Marshal(elliptic.P256(), ecKey.X, ecKey.Y),
			}}}},
		}}
		pub, err := pkey.ECDSA()
		require.NoError(t, err)
		require.EqualValues(t, &ecKey.PublicKey, pub)
		cryptoKey, err := pkey.CryptoPublicKey()
		require.NoError(t, err)
		require.EqualValues(t, ecKey.Public(), cryptoKey)
	})

	t.Run("transparent-compressed-prime", func(t *testing.T) {
		comp := KeyCompressionTypeECPublicKeyTypeX9_62CompressedPrime
		pkey := PublicKey{KeyBlock: KeyBlock{
			KeyFormatType:      KeyFormatTypeTransparentECDSAPublicKey,
			KeyCompressionType: comp,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{TransparentECDSAPublicKey: &TransparentECDSAPublicKey{
				RecommendedCurve: RecommendedCurveP_256,
				QString:          elliptic.MarshalCompressed(elliptic.P256(), ecKey.X, ecKey.Y),
			}}}},
		}}
		pub, err := pkey.ECDSA()
		require.NoError(t, err)
		require.EqualValues(t, &ecKey.PublicKey, pub)
		cryptoKey, err := pkey.CryptoPublicKey()
		require.NoError(t, err)
		require.EqualValues(t, ecKey.Public(), cryptoKey)
	})
}

func TestPrivateKey_RSA(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	t.Run("pkcs1", func(t *testing.T) {
		der := x509.MarshalPKCS1PrivateKey(rsaKey)
		pkey := PrivateKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypePKCS_1,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{
				KeyMaterial: KeyMaterial{Bytes: &der},
			}},
		}}
		pub, err := pkey.RSA()
		require.NoError(t, err)
		// Equal ignores the internal state of the keys (ie: the FIPS precomputed values), which may differ.
		require.True(t, rsaKey.Equal(pub), "the private keys differ")
		cryptoKey, err := pkey.CryptoPrivateKey()
		require.NoError(t, err)
		require.True(t, rsaKey.Equal(cryptoKey), "the private keys differ")
	})

	t.Run("pkcs8", func(t *testing.T) {
		der, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
		pkey := PrivateKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypePKCS_8,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{
				KeyMaterial: KeyMaterial{Bytes: &der},
			}},
		}}
		pub, err := pkey.RSA()
		require.NoError(t, err)
		// Equal ignores the internal state of the keys (ie: the FIPS precomputed values), which may differ.
		require.True(t, rsaKey.Equal(pub), "the private keys differ")
		cryptoKey, err := pkey.CryptoPrivateKey()
		require.NoError(t, err)
		require.True(t, rsaKey.Equal(cryptoKey), "the private keys differ")
	})

	t.Run("transparent", func(t *testing.T) {
		pkey := PrivateKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeTransparentRSAPrivateKey,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{TransparentRSAPrivateKey: &TransparentRSAPrivateKey{
				Modulus:         *rsaKey.N,
				PrivateExponent: rsaKey.D,
				PublicExponent:  big.NewInt(int64(rsaKey.E)),
				P:               rsaKey.Primes[0],
				Q:               rsaKey.Primes[1],
				PrimeExponentP:  rsaKey.Precomputed.Dp,
				PrimeExponentQ:  rsaKey.Precomputed.Dq,
				CRTCoefficient:  rsaKey.Precomputed.Qinv,
			}}}},
		}}
		pub, err := pkey.RSA()
		require.NoError(t, err)
		// Equal ignores the internal state of the keys (ie: the FIPS precomputed values), which may differ.
		require.True(t, rsaKey.Equal(pub), "the private keys differ")
		cryptoKey, err := pkey.CryptoPrivateKey()
		require.NoError(t, err)
		require.True(t, rsaKey.Equal(cryptoKey), "the private keys differ")
	})
}

func TestUsageLimits_Equals(t *testing.T) {
	count1 := int64(100)
	count2 := int64(200)

	t.Run("both nil counts", func(t *testing.T) {
		a := UsageLimits{UsageLimitsTotal: 10, UsageLimitsUnit: UsageLimitsUnitByte}
		b := UsageLimits{UsageLimitsTotal: 10, UsageLimitsUnit: UsageLimitsUnitByte}
		require.True(t, a.Equals(&b))
	})

	t.Run("both non-nil equal counts", func(t *testing.T) {
		a := UsageLimits{UsageLimitsTotal: 10, UsageLimitsCount: &count1}
		b := UsageLimits{UsageLimitsTotal: 10, UsageLimitsCount: &count1}
		require.True(t, a.Equals(&b))
	})

	t.Run("both non-nil different counts", func(t *testing.T) {
		a := UsageLimits{UsageLimitsTotal: 10, UsageLimitsCount: &count1}
		b := UsageLimits{UsageLimitsTotal: 10, UsageLimitsCount: &count2}
		require.False(t, a.Equals(&b))
	})

	t.Run("receiver nil count other non-nil", func(t *testing.T) {
		a := UsageLimits{UsageLimitsTotal: 10}
		b := UsageLimits{UsageLimitsTotal: 10, UsageLimitsCount: &count1}
		require.False(t, a.Equals(&b))
	})

	t.Run("receiver non-nil count other nil", func(t *testing.T) {
		a := UsageLimits{UsageLimitsTotal: 10, UsageLimitsCount: &count1}
		b := UsageLimits{UsageLimitsTotal: 10}
		require.False(t, a.Equals(&b))
	})

	t.Run("other is nil", func(t *testing.T) {
		a := UsageLimits{UsageLimitsTotal: 10}
		require.False(t, a.Equals(nil))
	})
}

func TestPrivateKey_ECDSA(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t.Run("pkcs8", func(t *testing.T) {
		der, _ := x509.MarshalPKCS8PrivateKey(ecKey)
		pkey := PrivateKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypePKCS_8,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{
				KeyMaterial: KeyMaterial{Bytes: &der},
			}},
		}}
		pub, err := pkey.ECDSA()
		require.NoError(t, err)
		require.EqualValues(t, ecKey, pub)
		cryptoKey, err := pkey.CryptoPrivateKey()
		require.NoError(t, err)
		require.EqualValues(t, ecKey, cryptoKey)
	})
	t.Run("sec1", func(t *testing.T) {
		der, _ := x509.MarshalECPrivateKey(ecKey)
		pkey := PrivateKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeECPrivateKey,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{
				KeyMaterial: KeyMaterial{Bytes: &der},
			}},
		}}
		pub, err := pkey.ECDSA()
		require.NoError(t, err)
		require.EqualValues(t, ecKey, pub)
		cryptoKey, err := pkey.CryptoPrivateKey()
		require.NoError(t, err)
		require.EqualValues(t, ecKey, cryptoKey)
	})

	t.Run("transparent", func(t *testing.T) {
		pkey := PrivateKey{KeyBlock: KeyBlock{
			KeyFormatType: KeyFormatTypeTransparentECDSAPrivateKey,
			KeyValue: &KeyValue{Plain: &PlainKeyValue{KeyMaterial: KeyMaterial{TransparentECDSAPrivateKey: &TransparentECDSAPrivateKey{
				RecommendedCurve: RecommendedCurveP_256,
				D:                *ecKey.D,
			}}}},
		}}
		pub, err := pkey.ECDSA()
		require.NoError(t, err)
		require.EqualValues(t, ecKey, pub)
		cryptoKey, err := pkey.CryptoPrivateKey()
		require.NoError(t, err)
		require.EqualValues(t, ecKey, cryptoKey)
	})
}

func TestPrivateKey_ECDSA_TransparentScalar(t *testing.T) {
	transparentKey := func(format KeyFormatType, curve RecommendedCurve, d *big.Int) *PrivateKey {
		material := KeyMaterial{}
		if format == KeyFormatTypeTransparentECPrivateKey {
			material.TransparentECPrivateKey = &TransparentECPrivateKey{RecommendedCurve: curve, D: *d}
		} else {
			material.TransparentECDSAPrivateKey = &TransparentECDSAPrivateKey{RecommendedCurve: curve, D: *d}
		}
		return &PrivateKey{KeyBlock: KeyBlock{
			KeyFormatType: format,
			KeyValue:      &KeyValue{Plain: &PlainKeyValue{KeyMaterial: material}},
		}}
	}

	for _, format := range []KeyFormatType{KeyFormatTypeTransparentECDSAPrivateKey, KeyFormatTypeTransparentECPrivateKey} {
		for _, tc := range []struct {
			curve RecommendedCurve
			size  int
		}{
			{RecommendedCurveP_256, 32},
			{RecommendedCurveP_521, 66},
		} {
			t.Run(ttlv.EnumStr(format)+"/"+ttlv.EnumStr(tc.curve), func(t *testing.T) {
				t.Run("short scalar is left-padded", func(t *testing.T) {
					key, err := transparentKey(format, tc.curve, big.NewInt(1)).ECDSA()
					require.NoError(t, err)
					raw, err := key.Bytes()
					require.NoError(t, err)
					expected := make([]byte, tc.size)
					expected[tc.size-1] = 1
					require.Equal(t, expected, raw)
				})
				t.Run("negative scalar is rejected", func(t *testing.T) {
					_, err := transparentKey(format, tc.curve, big.NewInt(-1)).ECDSA()
					require.ErrorContains(t, err, "invalid private scalar")
				})
				t.Run("oversized scalar is rejected", func(t *testing.T) {
					d := new(big.Int).Lsh(big.NewInt(1), uint(tc.size*8))
					_, err := transparentKey(format, tc.curve, d).ECDSA()
					require.ErrorContains(t, err, "invalid private scalar")
				})
			})
		}
	}
}

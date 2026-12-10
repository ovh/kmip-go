package kmipclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newTestCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestTlsConfigSharedByClients checks that clients sharing the same caller's config don't modify it, nor each
// other's config, through the certificate pool and the slices which a shallow copy of the config shares.
func TestTlsConfigSharedByClients(t *testing.T) {
	callerPool := x509.NewCertPool()
	caller := &tls.Config{
		RootCAs:      callerPool,
		Certificates: make([]tls.Certificate, 0, 4),
		CipherSuites: make([]uint16, 0, 4),
	}
	certA := tls.Certificate{OCSPStaple: []byte("A")}
	certB := tls.Certificate{OCSPStaple: []byte("B")}

	a := &opts{tlsCfg: caller, rootCAs: [][]byte{newTestCAPEM(t)}, certs: []tls.Certificate{certA}, tlsCiphers: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	cfgA, err := a.tlsConfig()
	require.NoError(t, err)
	b := &opts{tlsCfg: caller, certs: []tls.Certificate{certB}, tlsCiphers: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}
	_, err = b.tlsConfig()
	require.NoError(t, err)

	require.True(t, callerPool.Equal(x509.NewCertPool()), "the CA of a client leaked into the caller's pool")
	require.Equal(t, []tls.Certificate{certA}, cfgA.Certificates, "a client presents the certificate of another")
	require.Equal(t, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, cfgA.CipherSuites)
}

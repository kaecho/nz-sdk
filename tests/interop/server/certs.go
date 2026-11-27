package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const TestIssuerCN = "Nezha Interop Test CA"

// CertBundle holds an ephemeral CA + localhost leaf certificate used for
// HTTPS HTTPGet probe verification and TLS gRPC verification.
type CertBundle struct {
	CACertPEM   []byte
	LeafCertPEM []byte
	LeafKeyPEM  []byte
	TLSCert     tls.Certificate
	NotAfter    time.Time
	IssuerCN    string
	CAPath      string
}

// GenerateTestCertBundle generates an ephemeral ECDSA CA and leaf certificate
// valid for 127.0.0.1, ::1, and localhost with a deterministic UTC NotAfter.
func GenerateTestCertBundle(dir string) (*CertBundle, error) {
	notBefore := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)
	notAfter := time.Date(2032, 6, 15, 12, 34, 56, 0, time.UTC)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   TestIssuerCN,
			Organization: []string{"nz-sdk interop"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create ca cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("parse ca cert: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create leaf cert: %w", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})

	tlsCert, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load tls keypair: %w", err)
	}

	caPath := filepath.Join(dir, "interop-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write ca pem: %w", err)
	}

	return &CertBundle{
		CACertPEM:   caPEM,
		LeafCertPEM: leafPEM,
		LeafKeyPEM:  leafKeyPEM,
		TLSCert:     tlsCert,
		NotAfter:    notAfter,
		IssuerCN:    TestIssuerCN,
		CAPath:      caPath,
	}, nil
}

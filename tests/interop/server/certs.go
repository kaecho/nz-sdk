package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
// HTTPS HTTPGet probe verification, mock DoH server, and TLS gRPC verification.
type CertBundle struct {
	CACert      *x509.Certificate
	CAKey       *ecdsa.PrivateKey
	CACertPEM   []byte
	LeafCertPEM []byte
	LeafKeyPEM  []byte
	TLSCert     tls.Certificate
	NotAfter    time.Time
	IssuerCN    string
	CAPath      string
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:20], nil
}

// GenerateTestCertBundle generates an ephemeral ECDSA CA (with SKI/AKI for
// OpenSSL 3.5 VERIFY_X509_STRICT compatibility) and a localhost/127.0.0.1 leaf
// certificate with a deterministic UTC NotAfter.
func GenerateTestCertBundle(dir string) (*CertBundle, error) {
	return GenerateNamedCertBundle(dir, TestIssuerCN, "interop-ca.pem", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
}

// GenerateNamedCertBundle creates a standalone CA and initial leaf certificate.
func GenerateNamedCertBundle(dir, issuerCN, caFileName string, dnsNames []string, ips []net.IP) (*CertBundle, error) {
	notBefore := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)
	notAfter := time.Date(2032, 6, 15, 12, 34, 56, 0, time.UTC)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}
	caSKI, err := subjectKeyID(&caKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("ca ski: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   issuerCN,
			Organization: []string{"nz-sdk interop"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          caSKI,
		AuthorityKeyId:        caSKI,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create ca cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("parse ca cert: %w", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, caFileName)
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write ca pem: %w", err)
	}

	bundle := &CertBundle{
		CACert:    caCert,
		CAKey:     caKey,
		CACertPEM: caPEM,
		NotAfter:  notAfter,
		IssuerCN:  issuerCN,
		CAPath:    caPath,
	}

	leafCert, leafPEM, leafKeyPEM, err := bundle.SignLeaf(2, dnsNames, ips)
	if err != nil {
		return nil, err
	}
	bundle.TLSCert = leafCert
	bundle.LeafCertPEM = leafPEM
	bundle.LeafKeyPEM = leafKeyPEM
	return bundle, nil
}

// SignLeaf issues a new leaf certificate signed by this bundle's CA with proper
// SKI and AKI extensions (required by Python 3.13+ OpenSSL 3.5 strict X.509 checks).
func (b *CertBundle) SignLeaf(serial int64, dnsNames []string, ips []net.IP) (tls.Certificate, []byte, []byte, error) {
	notBefore := time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Second)
	cn := "localhost"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	leafSKI, err := subjectKeyID(&leafKey.PublicKey)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("leaf ski: %w", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             notBefore,
		NotAfter:              b.NotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          leafSKI,
		AuthorityKeyId:        b.CACert.SubjectKeyId,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, b.CACert, &leafKey.PublicKey, b.CAKey)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("create leaf cert: %w", err)
	}

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})

	tlsCert, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("load tls keypair: %w", err)
	}
	return tlsCert, leafPEM, leafKeyPEM, nil
}

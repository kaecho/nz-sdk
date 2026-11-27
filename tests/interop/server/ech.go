package server

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

const (
	echVersionDraft18 uint16 = 0xfe0d
	hpkeKEMX25519     uint16 = 0x0020
	hpkeKDFSHA256     uint16 = 0x0001
	hpkeAEADAES128GCM uint16 = 0x0001
	hpkeAEADAES256GCM uint16 = 0x0002
	hpkeAEADChaCha20  uint16 = 0x0003
)

// ECHKeyPair holds a freshly generated X25519 ECH keypair, its marshalled
// RFC 9849 ECHConfig + ECHConfigList, and the ready-to-use Go crypto/tls key.
type ECHKeyPair struct {
	ConfigID         uint8
	PublicName       string
	MaxNameLength    uint8
	RawConfig        []byte // single ECHConfig (with 4-byte version||length header)
	ConfigList       []byte // ECHConfigList (2-byte total length prefix + RawConfig)
	ConfigListBase64 string
	TLSKey           tls.EncryptedClientHelloKey
}

// GenerateECHKey creates a fresh DHKEM(X25519, HKDF-SHA256) ECH key and
// marshals an RFC 9849 (version 0xfe0d) ECHConfig + ECHConfigList compatible
// with Go 1.24+/1.27 crypto/tls and docs/ECH_SPEC.md.
func GenerateECHKey(configID uint8, publicName string, maxNameLen uint8) (*ECHKeyPair, error) {
	if publicName == "" || len(publicName) > 255 {
		return nil, fmt.Errorf("invalid ECH public_name %q", publicName)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 ECH key: %w", err)
	}
	rawPriv := priv.Bytes()
	rawPub := priv.PublicKey().Bytes()

	rawCfg := MarshalECHConfig(configID, rawPub, publicName, maxNameLen)
	cfgList := MarshalECHConfigList(rawCfg)

	return &ECHKeyPair{
		ConfigID:         configID,
		PublicName:       publicName,
		MaxNameLength:    maxNameLen,
		RawConfig:        rawCfg,
		ConfigList:       cfgList,
		ConfigListBase64: base64.StdEncoding.EncodeToString(cfgList),
		TLSKey: tls.EncryptedClientHelloKey{
			Config:      rawCfg,
			PrivateKey:  rawPriv,
			SendAsRetry: true,
		},
	}, nil
}

// MarshalECHConfig encodes a single RFC 9849 ECHConfig (version 0xfe0d) using
// DHKEM(X25519, HKDF-SHA256) and HKDF-SHA256 with AES-128-GCM, AES-256-GCM, and
// ChaCha20Poly1305 cipher suites.
func MarshalECHConfig(configID uint8, x25519PubKey []byte, publicName string, maxNameLen uint8) []byte {
	var contents []byte
	// config_id (1 byte)
	contents = append(contents, configID)
	// kem_id (2 bytes) = 0x0020 (X25519)
	contents = binary.BigEndian.AppendUint16(contents, hpkeKEMX25519)
	// public_key (2-byte len + raw bytes)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(x25519PubKey)))
	contents = append(contents, x25519PubKey...)
	// cipher_suites (2-byte len + pairs of (kdf_id, aead_id))
	suites := [][2]uint16{
		{hpkeKDFSHA256, hpkeAEADAES128GCM},
		{hpkeKDFSHA256, hpkeAEADAES256GCM},
		{hpkeKDFSHA256, hpkeAEADChaCha20},
	}
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(suites)*4))
	for _, s := range suites {
		contents = binary.BigEndian.AppendUint16(contents, s[0])
		contents = binary.BigEndian.AppendUint16(contents, s[1])
	}
	// maximum_name_length (1 byte)
	contents = append(contents, maxNameLen)
	// public_name (1-byte len + ASCII bytes)
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	// extensions (2-byte len = 0)
	contents = binary.BigEndian.AppendUint16(contents, 0)

	// ECHConfig = version (0xfe0d) || uint16(len(contents)) || contents
	out := make([]byte, 0, 4+len(contents))
	out = binary.BigEndian.AppendUint16(out, echVersionDraft18)
	out = binary.BigEndian.AppendUint16(out, uint16(len(contents)))
	out = append(out, contents...)
	return out
}

// MarshalECHConfigList wraps one or more raw ECHConfig blobs in a 2-byte
// length-prefixed ECHConfigList.
func MarshalECHConfigList(configs ...[]byte) []byte {
	total := 0
	for _, c := range configs {
		total += len(c)
	}
	out := make([]byte, 0, 2+total)
	out = binary.BigEndian.AppendUint16(out, uint16(total))
	for _, c := range configs {
		out = append(out, c...)
	}
	return out
}

// BuildECHTLSConfig constructs a Go 1.24+/1.27 native server-side TLS 1.3 ECH
// configuration with ALPN "h2" and SNI-based certificate selection (inner host
// certs in innerCerts; outer public_name fallback cert in outerCert).
func BuildECHTLSConfig(keys []tls.EncryptedClientHelloKey, innerCerts map[string]*tls.Certificate, outerCert *tls.Certificate) *tls.Config {
	normCerts := make(map[string]*tls.Certificate, len(innerCerts))
	for host, cert := range innerCerts {
		normCerts[strings.ToLower(strings.TrimSuffix(host, "."))] = cert
	}
	keysCopy := append([]tls.EncryptedClientHelloKey(nil), keys...)

	return &tls.Config{
		MinVersion:               tls.VersionTLS13,
		NextProtos:               []string{"h2"},
		EncryptedClientHelloKeys: keysCopy,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := strings.ToLower(strings.TrimSuffix(chi.ServerName, "."))
			if cert, ok := normCerts[name]; ok && cert != nil {
				return cert, nil
			}
			if outerCert != nil {
				return outerCert, nil
			}
			return nil, fmt.Errorf("no TLS certificate configured for server name %q", chi.ServerName)
		},
	}
}

// EncodeHTTPSRData encodes RFC 9460 HTTPS (TYPE 65) ServiceMode RDATA with
// SvcPriority=1, TargetName=".", and SvcParams in ascending numeric key order:
//   - key 1 (alpn)
//   - key 4 (ipv4hint), when IPv4 addresses are provided
//   - key 5 (ech), when echConfigList is non-empty
//   - key 6 (ipv6hint), when IPv6 addresses are provided
func EncodeHTTPSRData(alpn []string, ips []net.IP, echConfigList []byte) []byte {
	var rdata []byte
	// SvcPriority = 1 (ServiceMode)
	rdata = binary.BigEndian.AppendUint16(rdata, 1)
	// TargetName = "." (root label = single 0x00 byte)
	rdata = append(rdata, 0x00)

	// Key 1: alpn
	if len(alpn) > 0 {
		var val []byte
		for _, proto := range alpn {
			if len(proto) > 0 && len(proto) <= 255 {
				val = append(val, byte(len(proto)))
				val = append(val, proto...)
			}
		}
		if len(val) > 0 {
			rdata = binary.BigEndian.AppendUint16(rdata, 1)
			rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(val)))
			rdata = append(rdata, val...)
		}
	}

	// Key 4: ipv4hint
	var v4Hint []byte
	var v6Hint []byte
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			v4Hint = append(v4Hint, v4...)
		} else if v6 := ip.To16(); v6 != nil {
			v6Hint = append(v6Hint, v6...)
		}
	}
	if len(v4Hint) > 0 {
		rdata = binary.BigEndian.AppendUint16(rdata, 4)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(v4Hint)))
		rdata = append(rdata, v4Hint...)
	}

	// Key 5: ech (ECHConfigList bytes)
	if len(echConfigList) > 0 {
		rdata = binary.BigEndian.AppendUint16(rdata, 5)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(echConfigList)))
		rdata = append(rdata, echConfigList...)
	}

	// Key 6: ipv6hint
	if len(v6Hint) > 0 {
		rdata = binary.BigEndian.AppendUint16(rdata, 6)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(v6Hint)))
		rdata = append(rdata, v6Hint...)
	}

	return rdata
}

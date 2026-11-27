package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// TLS fatal unrecognized_name (112 = 0x70) alert record (RFC 5246 / RFC 8446).
var tlsAlertUnrecognizedName = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70}

// ClientHelloObservation records raw TLS ClientHello SNI extension inspection.
type ClientHelloObservation struct {
	HasSNI     bool
	SNI        string
	Rejected   bool
	RawBytes   int
	ObservedAt time.Time
}

// ParseClientHelloSNI parses a raw TLS ClientHello record (starting at the
// 5-byte TLS record header 0x16 ...) and returns whether RFC 6066 extension
// 0x0000 (server_name) is present and its host_name value if present.
func ParseClientHelloSNI(record []byte) (hasSNI bool, sni string, err error) {
	if len(record) < 5 {
		return false, "", errors.New("TLS record shorter than 5 bytes")
	}
	if record[0] != 0x16 {
		return false, "", fmt.Errorf("not a TLS Handshake record: type=0x%02x", record[0])
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if len(record) < 5+recLen {
		return false, "", fmt.Errorf("truncated TLS record: have %d need %d", len(record), 5+recLen)
	}
	payload := record[5 : 5+recLen]
	if len(payload) < 4 {
		return false, "", errors.New("truncated TLS handshake header")
	}
	if payload[0] != 0x01 {
		return false, "", fmt.Errorf("not a ClientHello handshake message: type=0x%02x", payload[0])
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if len(payload) < 4+hsLen {
		return false, "", fmt.Errorf("truncated ClientHello body: have %d need %d", len(payload)-4, hsLen)
	}
	body := payload[4 : 4+hsLen]
	pos := 0
	// ClientVersion (2) + Random (32)
	if len(body) < 34 {
		return false, "", errors.New("ClientHello too short for version+random")
	}
	pos += 34
	// SessionID
	if pos+1 > len(body) {
		return false, "", errors.New("ClientHello missing session_id length")
	}
	sidLen := int(body[pos])
	pos += 1 + sidLen
	// CipherSuites
	if pos+2 > len(body) {
		return false, "", errors.New("ClientHello missing cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	// CompressionMethods
	if pos+1 > len(body) {
		return false, "", errors.New("ClientHello missing compression_methods length")
	}
	cmLen := int(body[pos])
	pos += 1 + cmLen
	if pos > len(body) {
		return false, "", errors.New("ClientHello body truncated before extensions")
	}
	if pos == len(body) {
		// No extensions block at all -> SNI absent.
		return false, "", nil
	}
	if pos+2 > len(body) {
		return false, "", errors.New("ClientHello truncated extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(body) {
		return false, "", errors.New("ClientHello extensions exceed body length")
	}
	extEnd := pos + extTotal
	for pos < extEnd {
		if pos+4 > extEnd {
			return false, "", errors.New("truncated TLS extension header")
		}
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return false, "", errors.New("truncated TLS extension payload")
		}
		extData := body[pos : pos+extLen]
		pos += extLen

		if extType == 0x0000 { // RFC 6066 server_name
			if len(extData) < 2 {
				return true, "", nil
			}
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+listLen > len(extData) {
				return true, "", errors.New("truncated server_name list")
			}
			lpos := 2
			lend := 2 + listLen
			for lpos+3 <= lend {
				nameType := extData[lpos]
				nameLen := int(binary.BigEndian.Uint16(extData[lpos+1 : lpos+3]))
				lpos += 3
				if lpos+nameLen > lend {
					return true, "", errors.New("truncated host_name in server_name")
				}
				if nameType == 0x00 {
					return true, string(extData[lpos : lpos+nameLen]), nil
				}
				lpos += nameLen
			}
			return true, "", nil
		}
	}
	return false, "", nil
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

// ClientHelloSniffListener wraps a TCP listener to inspect raw TLS ClientHello
// bytes on every accepted connection before handing the replayed connection to
// grpc/crypto/tls. If RequireSNI is non-empty, connections whose ClientHello SNI
// does not match RequireSNI receive a literal fatal TLS unrecognized_name alert
// (112) and are closed without forwarding to the gRPC server.
type ClientHelloSniffListener struct {
	inner      net.Listener
	requireSNI string

	mu           sync.Mutex
	observations []ClientHelloObservation
	notifyCh     chan struct{}
}

// NewClientHelloSniffListener creates a listening TCP sniffer on 127.0.0.1:0.
func NewClientHelloSniffListener(requireSNI string) (*ClientHelloSniffListener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &ClientHelloSniffListener{
		inner:      ln,
		requireSNI: requireSNI,
		notifyCh:   make(chan struct{}, 64),
	}, nil
}

func (l *ClientHelloSniffListener) Addr() net.Addr { return l.inner.Addr() }
func (l *ClientHelloSniffListener) Close() error   { return l.inner.Close() }

// Observations returns a snapshot of all ClientHello observations seen so far.
func (l *ClientHelloSniffListener) Observations() []ClientHelloObservation {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]ClientHelloObservation(nil), l.observations...)
}

// WaitObservations blocks until at least n ClientHello records have been sniffed.
func (l *ClientHelloSniffListener) WaitObservations(ctx context.Context, n int) ([]ClientHelloObservation, error) {
	for {
		obs := l.Observations()
		if len(obs) >= n {
			return obs, nil
		}
		select {
		case <-l.notifyCh:
		case <-ctx.Done():
			return l.Observations(), fmt.Errorf("timed out waiting for %d ClientHello observations (got %d): %w", n, len(l.Observations()), ctx.Err())
		}
	}
}

func (l *ClientHelloSniffListener) record(obs ClientHelloObservation) {
	l.mu.Lock()
	l.observations = append(l.observations, obs)
	l.mu.Unlock()
	select {
	case l.notifyCh <- struct{}{}:
	default:
	}
}

func (l *ClientHelloSniffListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}

		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			_ = conn.Close()
			continue
		}

		// Only parse if this is a TLS Handshake record (0x16); otherwise replay raw bytes.
		if hdr[0] != 0x16 {
			_ = conn.SetReadDeadline(time.Time{})
			return &prefixConn{
				Conn:   conn,
				reader: io.MultiReader(bytes.NewReader(hdr), conn),
			}, nil
		}

		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > 16384+2048 {
			_ = conn.Close()
			continue
		}
		rawRecord := make([]byte, 5+recLen)
		copy(rawRecord[:5], hdr)
		if _, err := io.ReadFull(conn, rawRecord[5:]); err != nil {
			_ = conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Time{})

		hasSNI, sni, parseErr := ParseClientHelloSNI(rawRecord)
		if parseErr == nil {
			rejected := l.requireSNI != "" && (!hasSNI || sni != l.requireSNI)
			l.record(ClientHelloObservation{
				HasSNI:     hasSNI,
				SNI:        sni,
				Rejected:   rejected,
				RawBytes:   len(rawRecord),
				ObservedAt: time.Now(),
			})
			if rejected {
				// Emit exact RFC 5246/8446 fatal unrecognized_name (112) alert and close!
				_, _ = conn.Write(tlsAlertUnrecognizedName)
				_ = conn.Close()
				continue
			}
		}

		return &prefixConn{
			Conn:   conn,
			reader: io.MultiReader(bytes.NewReader(rawRecord), conn),
		}, nil
	}
}

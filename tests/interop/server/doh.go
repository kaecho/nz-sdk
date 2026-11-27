package server

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

const (
	dnsTypeA     uint16 = 1
	dnsTypeAAAA  uint16 = 28
	dnsTypeHTTPS uint16 = 65
	dnsClassIN   uint16 = 1
)

// DoHQueryRecord captures one RFC 8484 query received by MockDoHServer.
type DoHQueryRecord struct {
	Method      string
	ContentType string
	Name        string
	QType       uint16
}

// MockDoHServer is an in-process HTTPS RFC 8484 DoH server serving deterministic
// DNS records over `POST /dns-query` (`application/dns-message`).
type MockDoHServer struct {
	srv      *httptest.Server
	mu       sync.Mutex
	records  map[string][]net.IP // lowercase domain -> IPv4/IPv6 answers
	httpsECH map[string][]byte   // lowercase domain -> RFC 9849 ECHConfigList bytes
	queries  []DoHQueryRecord
	postHits int
}

// StartMockDoHServer launches an HTTPS DoH server on 127.0.0.1:0 using the
// provided CertBundle (which must cover 127.0.0.1).
func StartMockDoHServer(bundle *CertBundle, staticRecords map[string][]net.IP) *MockDoHServer {
	norm := make(map[string][]net.IP, len(staticRecords))
	for k, v := range staticRecords {
		norm[strings.ToLower(strings.TrimSuffix(k, "."))] = append([]net.IP(nil), v...)
	}
	m := &MockDoHServer{
		records:  norm,
		httpsECH: make(map[string][]byte),
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(m.handleDNSQuery))
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{bundle.TLSCert},
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()
	m.srv = ts
	return m
}

// SetECHConfigList configures (or clears when empty) an RFC 9460 HTTPS (TYPE 65)
// SvcParamKey 5 (ech) record for domain. Domains without an ECH config continue
// returning NOERROR with 0 answers on HTTPS queries so non-ECH stealth tests
// keep their exact behavior.
func (m *MockDoHServer) SetECHConfigList(domain string, echConfigList []byte) {
	norm := strings.ToLower(strings.TrimSuffix(domain, "."))
	m.mu.Lock()
	if len(echConfigList) == 0 {
		delete(m.httpsECH, norm)
	} else {
		m.httpsECH[norm] = append([]byte(nil), echConfigList...)
	}
	m.mu.Unlock()
}

// URL returns the full RFC 8484 endpoint URL (https://127.0.0.1:<port>/dns-query).
func (m *MockDoHServer) URL() string {
	return m.srv.URL + "/dns-query"
}

// Close shuts down the mock DoH server.
func (m *MockDoHServer) Close() {
	m.srv.Close()
}

// ResetQueries clears recorded queries between sub-tests.
func (m *MockDoHServer) ResetQueries() {
	m.mu.Lock()
	m.queries = nil
	m.postHits = 0
	m.mu.Unlock()
}

// Queries returns a snapshot of recorded DoH queries and POST hit count.
func (m *MockDoHServer) Queries() ([]DoHQueryRecord, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]DoHQueryRecord(nil), m.queries...), m.postHits
}

func (m *MockDoHServer) handleDNSQuery(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/dns-query" {
		http.NotFound(w, r)
		return
	}

	var wireReq []byte
	var err error
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))

	switch r.Method {
	case http.MethodPost:
		if ct != "application/dns-message" {
			http.Error(w, "Content-Type must be application/dns-message", http.StatusUnsupportedMediaType)
			return
		}
		wireReq, err = io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			http.Error(w, "failed to read body", http.StatusBadRequest)
			return
		}
	case http.MethodGet:
		raw := r.URL.Query().Get("dns")
		if raw == "" {
			http.Error(w, "missing dns param", http.StatusBadRequest)
			return
		}
		wireReq, err = base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			http.Error(w, "invalid base64url dns param", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	txID, qname, qtype, qclass, qEnd, err := parseDNSQuestion(wireReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid DNS query: %v", err), http.StatusBadRequest)
		return
	}

	normName := strings.ToLower(strings.TrimSuffix(qname, "."))
	m.mu.Lock()
	m.queries = append(m.queries, DoHQueryRecord{
		Method:      r.Method,
		ContentType: ct,
		Name:        normName,
		QType:       qtype,
	})
	if r.Method == http.MethodPost {
		m.postHits++
	}
	ips, hasIPs := m.records[normName]
	echCfg, hasECH := m.httpsECH[normName]
	exists := hasIPs || hasECH
	m.mu.Unlock()

	wireResp := buildDNSResponse(txID, wireReq[12:qEnd], qtype, qclass, exists, ips, echCfg)
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(wireResp)
}

func parseDNSQuestion(pkt []byte) (txID uint16, name string, qtype uint16, qclass uint16, qEnd int, err error) {
	if len(pkt) < 12 {
		return 0, "", 0, 0, 0, errors.New("dns packet shorter than 12 bytes")
	}
	txID = binary.BigEndian.Uint16(pkt[0:2])
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount < 1 {
		return 0, "", 0, 0, 0, errors.New("dns query has 0 questions")
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(pkt) {
			return 0, "", 0, 0, 0, errors.New("truncated qname")
		}
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if (l & 0xC0) != 0 {
			return 0, "", 0, 0, 0, errors.New("unexpected compression pointer in question")
		}
		if pos+l > len(pkt) {
			return 0, "", 0, 0, 0, errors.New("truncated label in qname")
		}
		labels = append(labels, string(pkt[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(pkt) {
		return 0, "", 0, 0, 0, errors.New("truncated qtype/qclass")
	}
	qtype = binary.BigEndian.Uint16(pkt[pos : pos+2])
	qclass = binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
	qEnd = pos + 4
	return txID, strings.Join(labels, "."), qtype, qclass, qEnd, nil
}

func buildDNSResponse(txID uint16, rawQuestion []byte, qtype uint16, qclass uint16, exists bool, ips []net.IP, echCfg []byte) []byte {
	var answers [][]byte
	if exists && qclass == dnsClassIN {
		switch qtype {
		case dnsTypeA:
			for _, ip := range ips {
				if v4 := ip.To4(); v4 != nil {
					answers = append(answers, encodeDNSAnswer(dnsTypeA, 120, v4))
				}
			}
		case dnsTypeAAAA:
			for _, ip := range ips {
				if ip.To4() == nil {
					if v6 := ip.To16(); v6 != nil {
						answers = append(answers, encodeDNSAnswer(dnsTypeAAAA, 120, v6))
					}
				}
			}
		case dnsTypeHTTPS:
			if len(echCfg) > 0 {
				rdata := EncodeHTTPSRData([]string{"h2"}, ips, echCfg)
				answers = append(answers, encodeDNSAnswer(dnsTypeHTTPS, 120, rdata))
			}
		}
	}

	flags := uint16(0x8180) // QR=1, RD=1, RA=1, RCODE=0 (NOERROR)
	if !exists {
		flags |= 3 // RCODE=3 (NXDOMAIN)
	}

	var out []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)                    // QDCOUNT
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(answers))) // ANCOUNT
	out = append(out, hdr...)
	out = append(out, rawQuestion...)
	for _, ans := range answers {
		out = append(out, ans...)
	}
	return out
}

func encodeDNSAnswer(rtype uint16, ttl uint32, rdata []byte) []byte {
	// Compressed pointer 0xC00C pointing to question QNAME at offset 12
	rec := make([]byte, 12+len(rdata))
	rec[0] = 0xC0
	rec[1] = 0x0C
	binary.BigEndian.PutUint16(rec[2:4], rtype)
	binary.BigEndian.PutUint16(rec[4:6], dnsClassIN)
	binary.BigEndian.PutUint32(rec[6:10], ttl)
	binary.BigEndian.PutUint16(rec[10:12], uint16(len(rdata)))
	copy(rec[12:], rdata)
	return rec
}

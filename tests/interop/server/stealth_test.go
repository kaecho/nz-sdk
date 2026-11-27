package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func buildSimpleDNSQuery(name string, qtype uint16) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x0000) // ID=0 per RFC 8484
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	out := append([]byte(nil), hdr...)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0x00)
	out = binary.BigEndian.AppendUint16(out, qtype)
	out = binary.BigEndian.AppendUint16(out, dnsClassIN)
	return out
}

func TestMockDoHServerRFC8484(t *testing.T) {
	bundle, err := GenerateTestCertBundle(t.TempDir())
	if err != nil {
		t.Fatalf("GenerateTestCertBundle: %v", err)
	}
	doh := StartMockDoHServer(bundle, map[string][]net.IP{
		"real.panel.test": {net.ParseIP("127.0.0.1")},
	})
	defer doh.Close()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle.CACertPEM)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// Query A record for real.panel.test
	req, err := http.NewRequest(http.MethodPost, doh.URL(), bytes.NewReader(buildSimpleDNSQuery("real.panel.test", dnsTypeA)))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("DoH POST failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DoH status = %d, want 200", resp.StatusCode)
	}
	wire, _ := io.ReadAll(resp.Body)
	if len(wire) < 16 {
		t.Fatalf("DoH response too short: %x", wire)
	}
	ancount := binary.BigEndian.Uint16(wire[6:8])
	if ancount != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", ancount)
	}
	// Last 4 bytes must be 127.0.0.1
	gotIP := net.IP(wire[len(wire)-4:])
	if !gotIP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("answer IP = %v, want 127.0.0.1", gotIP)
	}

	// Query unknown domain -> NXDOMAIN (RCODE=3)
	reqNX, _ := http.NewRequest(http.MethodPost, doh.URL(), bytes.NewReader(buildSimpleDNSQuery("missing.panel.test", dnsTypeA)))
	reqNX.Header.Set("Content-Type", "application/dns-message")
	respNX, err := client.Do(reqNX)
	if err != nil {
		t.Fatalf("DoH NXDOMAIN request failed: %v", err)
	}
	wireNX, _ := io.ReadAll(respNX.Body)
	_ = respNX.Body.Close()
	if rcode := binary.BigEndian.Uint16(wireNX[2:4]) & 0x000f; rcode != 3 {
		t.Fatalf("RCODE = %d, want 3 (NXDOMAIN)", rcode)
	}

	queries, postHits := doh.Queries()
	if postHits != 2 || len(queries) != 2 {
		t.Fatalf("queries=%d postHits=%d, want 2/2", len(queries), postHits)
	}
}

func TestClientHelloSniffListenerAndUnrecognizedNameAlert(t *testing.T) {
	bundle, err := GenerateTestCertBundle(t.TempDir())
	if err != nil {
		t.Fatalf("GenerateTestCertBundle: %v", err)
	}
	leafCert, _, _, err := bundle.SignLeaf(10, []string{"real.panel.test"}, nil)
	if err != nil {
		t.Fatalf("SignLeaf: %v", err)
	}

	// Verify SKI/AKI are present on both CA and leaf cert (OpenSSL 3.5 strict mode)
	if len(bundle.CACert.SubjectKeyId) == 0 || len(bundle.CACert.AuthorityKeyId) == 0 {
		t.Fatal("CA cert missing SKI/AKI")
	}
	parsedLeaf, err := x509.ParseCertificate(leafCert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(parsedLeaf.SubjectKeyId) == 0 || len(parsedLeaf.AuthorityKeyId) == 0 {
		t.Fatal("leaf cert missing SKI/AKI")
	}

	// 1. Sniff SNI-omitted ClientHello (Go tls.Dial with ServerName="" to IP literal)
	sniffer, err := NewClientHelloSniffListener("")
	if err != nil {
		t.Fatalf("NewClientHelloSniffListener: %v", err)
	}
	defer sniffer.Close()

	go func() {
		conn, err := sniffer.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tconn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{leafCert}})
		_ = tconn.Handshake()
	}()

	rawConn, err := net.DialTimeout("tcp", sniffer.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	tClient := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
	if err := tClient.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	_ = tClient.Close()

	obs, err := sniffer.WaitObservations(context.Background(), 1)
	if err != nil {
		t.Fatalf("WaitObservations: %v", err)
	}
	if obs[0].HasSNI {
		t.Fatalf("expected HasSNI=false when omitted, got HasSNI=true SNI=%q", obs[0].SNI)
	}

	// 2. SNI-enforcing sniffer rejects omitted SNI with unrecognized_name alert and accepts matching SNI
	enforcing, err := NewClientHelloSniffListener("real.panel.test")
	if err != nil {
		t.Fatalf("NewClientHelloSniffListener(enforcing): %v", err)
	}
	defer enforcing.Close()

	go func() {
		conn, err := enforcing.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tconn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{leafCert}})
		_ = tconn.Handshake()
	}()

	// Attempt without SNI -> must fail with unrecognized name
	c1, err := net.DialTimeout("tcp", enforcing.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	err1 := tls.Client(c1, &tls.Config{InsecureSkipVerify: true}).Handshake()
	_ = c1.Close()
	if err1 == nil || !strings.Contains(strings.ToLower(err1.Error()), "unrecognized name") {
		t.Fatalf("expected unrecognized name TLS alert, got: %v", err1)
	}

	// Attempt with real.panel.test SNI -> must succeed
	c2, err := net.DialTimeout("tcp", enforcing.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	tc2 := tls.Client(c2, &tls.Config{ServerName: "real.panel.test", InsecureSkipVerify: true})
	if err := tc2.Handshake(); err != nil {
		t.Fatalf("matching SNI handshake failed: %v", err)
	}
	_ = tc2.Close()

	obs2, err := enforcing.WaitObservations(context.Background(), 2)
	if err != nil {
		t.Fatalf("WaitObservations(2): %v", err)
	}
	if obs2[0].HasSNI || !obs2[0].Rejected {
		t.Fatalf("obs[0] = %+v, want HasSNI=false Rejected=true", obs2[0])
	}
	if !obs2[1].HasSNI || obs2[1].SNI != "real.panel.test" || obs2[1].Rejected {
		t.Fatalf("obs[1] = %+v, want HasSNI=true SNI=real.panel.test Rejected=false", obs2[1])
	}
}

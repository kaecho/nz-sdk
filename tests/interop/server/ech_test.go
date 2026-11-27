package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	pb "github.com/kaecho/nz-sdk/tests/interop/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

// parseHTTPSAnswerECH extracts the SvcParamKey 5 (ech) bytes from a single-answer
// RFC 8484 DNS response to a TYPE 65 (HTTPS) query.
func parseHTTPSAnswerECH(wire []byte) (ancount uint16, echBytes []byte, err error) {
	if len(wire) < 12 {
		return 0, nil, errors.New("dns response shorter than 12 bytes")
	}
	ancount = binary.BigEndian.Uint16(wire[6:8])
	if ancount == 0 {
		return 0, nil, nil
	}
	// Skip question section
	pos := 12
	for pos < len(wire) {
		l := int(wire[pos])
		pos++
		if l == 0 {
			break
		}
		pos += l
	}
	pos += 4 // QTYPE + QCLASS
	if pos+12 > len(wire) {
		return ancount, nil, errors.New("truncated answer header")
	}
	// Skip compressed name (2) + type (2) + class (2) + ttl (4)
	rtype := binary.BigEndian.Uint16(wire[pos+2 : pos+4])
	if rtype != dnsTypeHTTPS {
		return ancount, nil, errors.New("answer record is not HTTPS (TYPE 65)")
	}
	rdLen := int(binary.BigEndian.Uint16(wire[pos+10 : pos+12]))
	pos += 12
	if pos+rdLen > len(wire) {
		return ancount, nil, errors.New("truncated HTTPS RDATA")
	}
	rdata := wire[pos : pos+rdLen]
	// SvcPriority (2) + TargetName "." (1 byte 0x00)
	if len(rdata) < 3 || binary.BigEndian.Uint16(rdata[0:2]) != 1 || rdata[2] != 0x00 {
		return ancount, nil, errors.New("unexpected HTTPS SvcPriority/TargetName")
	}
	p := 3
	for p+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[p : p+2])
		vlen := int(binary.BigEndian.Uint16(rdata[p+2 : p+4]))
		p += 4
		if p+vlen > len(rdata) {
			return ancount, nil, errors.New("truncated SvcParam value")
		}
		if key == 5 {
			return ancount, append([]byte(nil), rdata[p:p+vlen]...), nil
		}
		p += vlen
	}
	return ancount, nil, nil
}

func TestMockDoHServerHTTPSRecordECH(t *testing.T) {
	bundle, err := GenerateTestCertBundle(t.TempDir())
	if err != nil {
		t.Fatalf("GenerateTestCertBundle: %v", err)
	}
	echKey, err := GenerateECHKey(42, "public.ech.test", 64)
	if err != nil {
		t.Fatalf("GenerateECHKey: %v", err)
	}

	doh := StartMockDoHServer(bundle, map[string][]net.IP{
		"ech.panel.test":  {net.ParseIP("127.0.0.1")},
		"real.panel.test": {net.ParseIP("127.0.0.1")},
	})
	defer doh.Close()
	doh.SetECHConfigList("ech.panel.test", echKey.ConfigList)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle.CACertPEM)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	doQuery := func(name string, qtype uint16) []byte {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, doh.URL(), bytes.NewReader(buildSimpleDNSQuery(name, qtype)))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("DoH POST %s/%d: %v", name, qtype, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("DoH status = %d, want 200", resp.StatusCode)
		}
		wire, _ := io.ReadAll(resp.Body)
		return wire
	}

	// 1. ech.panel.test TYPE 65 returns exact ECHConfigList in SvcParamKey 5
	wireECH := doQuery("ech.panel.test", dnsTypeHTTPS)
	if rcode := binary.BigEndian.Uint16(wireECH[2:4]) & 0x000f; rcode != 0 {
		t.Fatalf("RCODE = %d, want 0", rcode)
	}
	ancount, gotECH, err := parseHTTPSAnswerECH(wireECH)
	if err != nil {
		t.Fatalf("parseHTTPSAnswerECH: %v", err)
	}
	if ancount != 1 || !bytes.Equal(gotECH, echKey.ConfigList) {
		t.Fatalf("HTTPS answer ancount=%d ech_len=%d, want 1 / %d exact match", ancount, len(gotECH), len(echKey.ConfigList))
	}

	// 2. real.panel.test (non-ECH domain) TYPE 65 returns NOERROR + ANCOUNT=0
	wireNoECH := doQuery("real.panel.test", dnsTypeHTTPS)
	if rcode := binary.BigEndian.Uint16(wireNoECH[2:4]) & 0x000f; rcode != 0 {
		t.Fatalf("non-ECH domain HTTPS RCODE = %d, want 0 (NOERROR)", rcode)
	}
	if an := binary.BigEndian.Uint16(wireNoECH[6:8]); an != 0 {
		t.Fatalf("non-ECH domain HTTPS ANCOUNT = %d, want 0", an)
	}
}

func TestGoNativeECHServerWithSnifferAndRetryConfigs(t *testing.T) {
	dir := t.TempDir()
	bundle, err := GenerateTestCertBundle(dir)
	if err != nil {
		t.Fatalf("GenerateTestCertBundle: %v", err)
	}
	publicCert, _, _, err := bundle.SignLeaf(300, []string{"public.ech.test"}, nil)
	if err != nil {
		t.Fatalf("SignLeaf(public): %v", err)
	}
	innerCert, _, _, err := bundle.SignLeaf(301, []string{"ech.panel.test"}, nil)
	if err != nil {
		t.Fatalf("SignLeaf(inner): %v", err)
	}

	staleKey, err := GenerateECHKey(1, "public.ech.test", 0)
	if err != nil {
		t.Fatalf("GenerateECHKey(stale): %v", err)
	}
	freshKey, err := GenerateECHKey(2, "public.ech.test", 64)
	if err != nil {
		t.Fatalf("GenerateECHKey(fresh): %v", err)
	}

	sniffer, err := NewClientHelloSniffListener("")
	if err != nil {
		t.Fatalf("NewClientHelloSniffListener: %v", err)
	}
	tlsCfg := BuildECHTLSConfig(
		[]tls.EncryptedClientHelloKey{freshKey.TLSKey},
		map[string]*tls.Certificate{"ech.panel.test": &innerCert},
		&publicCert,
	)
	const secret = "TestECHSecret123456"
	const uuid = "11111111-2222-4333-8444-555555555555"
	srv, err := NewInteropServer(ServerConfig{
		ExpectedSecret: secret,
		ExpectedUUID:   uuid,
		TLSConfig:      tlsCfg,
		Listener:       sniffer,
	})
	if err != nil {
		t.Fatalf("NewInteropServer: %v", err)
	}
	defer srv.Stop()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle.CACertPEM)

	// 1. Stale ECH config -> Go server rejects ECH & sends retry_configs with freshKey
	rawConn, err := net.DialTimeout("tcp", srv.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("Dial stale: %v", err)
	}
	staleClient := tls.Client(rawConn, &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     "ech.panel.test",
		RootCAs:                        pool,
		NextProtos:                     []string{"h2"},
		EncryptedClientHelloConfigList: staleKey.ConfigList,
	})
	err = staleClient.Handshake()
	_ = staleClient.Close()
	var rejErr *tls.ECHRejectionError
	if !errors.As(err, &rejErr) {
		t.Fatalf("expected *tls.ECHRejectionError on stale config, got: %v", err)
	}
	if !bytes.Equal(rejErr.RetryConfigList, freshKey.ConfigList) {
		t.Fatalf("RetryConfigList mismatch: got %x, want %x", rejErr.RetryConfigList, freshKey.ConfigList)
	}

	// 2. Retry over real gRPC using RetryConfigList -> ECHAccepted=true + ReportSystemInfo2 succeeds!
	clientTLS := credentials.NewTLS(&tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     "ech.panel.test",
		RootCAs:                        pool,
		NextProtos:                     []string{"h2"},
		EncryptedClientHelloConfigList: rejErr.RetryConfigList,
	})
	conn, err := grpc.NewClient(
		"passthrough:///"+srv.Addr(),
		grpc.WithTransportCredentials(clientTLS),
		grpc.WithAuthority("ech.panel.test"),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()

	client := pb.NewNezhaServiceClient(conn)
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"client-secret", secret,
		"client_secret", secret,
		"client-uuid", uuid,
		"client_uuid", uuid,
	))
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	receipt, err := client.ReportSystemInfo2(ctx, &pb.Host{Platform: "linux", Version: "v2.4.0"})
	if err != nil {
		t.Fatalf("ReportSystemInfo2 over ECH failed: %v", err)
	}
	if receipt.GetData() == 0 {
		t.Fatalf("unexpected dashboard_boot_time=0")
	}

	// Verify sniffer captured BOTH ClientHellos (stale id=1 then fresh id=2) with outer SNI="public.ech.test"
	obs := sniffer.Observations()
	if len(obs) != 2 {
		t.Fatalf("expected 2 ClientHello observations, got %d: %+v", len(obs), obs)
	}
	if obs[0].SNI != "public.ech.test" || !obs[0].HasECH || !obs[0].HasECHConfigID || obs[0].ECHConfigID != 1 {
		t.Fatalf("obs[0] = %+v, want SNI=public.ech.test HasECH=true id=1", obs[0])
	}
	if obs[1].SNI != "public.ech.test" || !obs[1].HasECH || !obs[1].HasECHConfigID || obs[1].ECHConfigID != 2 {
		t.Fatalf("obs[1] = %+v, want SNI=public.ech.test HasECH=true id=2", obs[1])
	}

	// Verify Go server recorded ECHAccepted=true, inner ServerName="ech.panel.test", ALPN="h2"
	states := srv.TLSStates("ReportSystemInfo2")
	if len(states) != 1 {
		t.Fatalf("expected 1 TLSState, got %d", len(states))
	}
	if !states[0].ECHAccepted || states[0].ServerName != "ech.panel.test" || states[0].NegotiatedProtocol != "h2" {
		t.Fatalf("TLSState = %+v, want ECHAccepted=true ServerName=ech.panel.test NegotiatedProtocol=h2", states[0])
	}
}

package server

import (
	"context"
	"encoding/binary"
	"math"
	"testing"
	"time"

	pb "github.com/kaecho/nz-sdk/tests/interop/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestCompareSemverAtLeast(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"v1.18.0", true},
		{"v2.4.0", true},
		{"2.4.0", true},
		{"v1.18.1-rc1", true},
		{"v1.17.9", false},
		{"v0.20.0", false},
	}
	for _, tc := range cases {
		got, err := CompareSemverAtLeast(tc.ver, 1, 18, 0)
		if err != nil {
			t.Fatalf("CompareSemverAtLeast(%q) error: %v", tc.ver, err)
		}
		if got != tc.want {
			t.Fatalf("CompareSemverAtLeast(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}
}

func TestValidateStateFinite(t *testing.T) {
	if err := ValidateStateFinite(&pb.State{Cpu: 12.5, Load1: 0.4}); err != nil {
		t.Fatalf("valid state rejected: %v", err)
	}
	if err := ValidateStateFinite(&pb.State{Cpu: math.NaN()}); err == nil {
		t.Fatal("NaN cpu should be rejected")
	}
	if err := ValidateStateFinite(&pb.State{Load5: math.Inf(1)}); err == nil {
		t.Fatal("+Inf load5 should be rejected")
	}
}

func TestStrictFourHeaderAuthEnforcement(t *testing.T) {
	const (
		secret = "interop-secret-123"
		uuid   = "11111111-2222-4333-8444-555555555555"
	)
	srv, err := NewInteropServer(ServerConfig{
		ExpectedSecret:    secret,
		ExpectedUUID:      uuid,
		DashboardBootTime: 1700000999,
	})
	if err != nil {
		t.Fatalf("NewInteropServer: %v", err)
	}
	defer srv.Stop()

	conn, err := grpc.NewClient(srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	client := pb.NewNezhaServiceClient(conn)

	// Missing underscored headers MUST be rejected.
	ctxMissing := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"client-secret", secret,
		"client-uuid", uuid,
	))
	if _, err := client.ReportSystemInfo2(ctxMissing, &pb.Host{Platform: "linux"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("missing underscore headers: got %v, want Unauthenticated", err)
	}

	// All 4 headers MUST succeed and return dashboard_boot_time.
	ctxOK := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"client-secret", secret,
		"client_secret", secret,
		"client-uuid", uuid,
		"client_uuid", uuid,
	))
	receipt, err := client.ReportSystemInfo2(ctxOK, &pb.Host{Platform: "linux", Version: "v2.4.0"})
	if err != nil {
		t.Fatalf("all 4 headers failed: %v", err)
	}
	if receipt.GetData() != 1700000999 {
		t.Fatalf("dashboard_boot_time = %d, want 1700000999", receipt.GetData())
	}
}

func TestGenerateTestCertBundleAndGoLayout(t *testing.T) {
	bundle, err := GenerateTestCertBundle(t.TempDir())
	if err != nil {
		t.Fatalf("GenerateTestCertBundle: %v", err)
	}
	formatted := bundle.NotAfter.UTC().Format("2006-01-02 15:04:05 +0000 UTC")
	parsed, err := time.Parse(goCertTimeLayout, formatted)
	if err != nil {
		t.Fatalf("Go cert layout parse failed for %q: %v", formatted, err)
	}
	if !parsed.Equal(bundle.NotAfter) {
		t.Fatalf("parsed %v != %v", parsed, bundle.NotAfter)
	}
}

func TestParseFMListFrames(t *testing.T) {
	dir := "/tmp/demo"
	// Build v1 NZFN frame
	v1 := append([]byte("NZFN"), make([]byte, 4)...)
	binary.BigEndian.PutUint32(v1[4:8], uint32(len(dir)))
	v1 = append(v1, dir...)
	v1 = append(v1, 0, byte(len("a.txt")))
	v1 = append(v1, "a.txt"...)
	v1 = append(v1, 1, byte(len("sub")))
	v1 = append(v1, "sub"...)

	e1, err := parseFMv1List(v1, dir)
	if err != nil {
		t.Fatalf("parseFMv1List: %v", err)
	}
	if e1["a.txt"] || !e1["sub"] {
		t.Fatalf("unexpected v1 entries: %v", e1)
	}

	// Build v2 NZL2 frame
	v2 := append([]byte("NZL2"), 0x01)
	v2 = binary.BigEndian.AppendUint32(v2, uint32(len(dir)))
	v2 = append(v2, dir...)
	v2 = append(v2, 0)
	v2 = binary.BigEndian.AppendUint16(v2, uint16(len("b.txt")))
	v2 = append(v2, "b.txt"...)

	last, e2, err := parseFMv2List(v2, dir)
	if err != nil {
		t.Fatalf("parseFMv2List: %v", err)
	}
	if !last || !hasKey(e2, "b.txt") || e2["b.txt"] {
		t.Fatalf("unexpected v2 entries: last=%v entries=%v", last, e2)
	}
}

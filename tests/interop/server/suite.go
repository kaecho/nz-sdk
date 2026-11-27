package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	pb "github.com/kaecho/nz-sdk/tests/interop/proto"
)

const (
	TaskTypeHTTPGet             uint64 = 1
	TaskTypeICMPPing            uint64 = 2
	TaskTypeTCPPing             uint64 = 3
	TaskTypeCommand             uint64 = 4
	TaskTypeUpgrade             uint64 = 6
	TaskTypeKeepalive           uint64 = 7
	TaskTypeTerminalGRPC        uint64 = 8
	TaskTypeNAT                 uint64 = 9
	TaskTypeFM                  uint64 = 11
	TaskTypeReportConfig        uint64 = 12
	TaskTypeApplyConfig         uint64 = 13
	TaskTypeServerTransferApply uint64 = 14
	TaskTypeExec                uint64 = 15
	TaskTypeFsList              uint64 = 16
	TaskTypeFsRead              uint64 = 17
	TaskTypeFsWrite             uint64 = 18
	TaskTypeFsDelete            uint64 = 19
	TaskTypeFsTransfer          uint64 = 20

	goCertTimeLayout = "2006-01-02 15:04:05 -0700 MST"
	testGeoIPv4      = "203.0.113.42"
)

// CheckResult records the outcome of a single interop verification check.
type CheckResult struct {
	Name   string
	Passed bool
	Detail string
	Err    error
}

// SuiteOptions holds fixtures required by RunSuite.
type SuiteOptions struct {
	WorkDir    string
	CertBundle *CertBundle
	IPAPIURL   string
	Timeout    time.Duration
	SkipApply  bool // optional: skip final ApplyConfig reload check if desired
}

// StartLocalIPAPIServer starts a local Cloudflare-trace-compatible HTTP server
// returning a deterministic public IPv4 so GeoIP works offline in CI.
func StartLocalIPAPIServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "fl=interop\nip=%s\nts=1700000000\n", testGeoIPv4)
	}))
}

// RunSuite executes the full Go wire-compatibility verification suite against a
// connected agent (Python or Node SDK).
func RunSuite(ctx context.Context, srv *InteropServer, opts SuiteOptions) ([]CheckResult, error) {
	if opts.Timeout == 0 {
		opts.Timeout = 90 * time.Second
	}
	suiteCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var results []CheckResult
	var nextTaskID atomic.Uint64
	nextTaskID.Store(1000)
	allocID := func() uint64 { return nextTaskID.Add(1) }

	runCheck := func(name string, fn func(context.Context) (string, error)) {
		checkCtx, checkCancel := context.WithTimeout(suiteCtx, 20*time.Second)
		defer checkCancel()
		detail, err := fn(checkCtx)
		r := CheckResult{Name: name, Passed: err == nil, Detail: detail, Err: err}
		results = append(results, r)
		if err != nil {
			fmt.Printf("[FAIL] %-36s %v\n", name, err)
		} else {
			fmt.Printf("[PASS] %-36s %s\n", name, detail)
		}
	}

	// 1. ReportSystemInfo2
	runCheck("ReportSystemInfo2", func(c context.Context) (string, error) {
		host, err := srv.WaitHost(c)
		if err != nil {
			return "", err
		}
		if host.GetPlatform() == "" {
			return "", errors.New("Host.platform is empty")
		}
		if host.GetArch() == "" {
			return "", errors.New("Host.arch is empty")
		}
		if len(host.GetCpu()) == 0 {
			return "", errors.New("Host.cpu is empty")
		}
		if host.GetMemTotal() == 0 {
			return "", errors.New("Host.mem_total is 0")
		}
		if host.GetDiskTotal() == 0 {
			return "", errors.New("Host.disk_total is 0")
		}
		if host.GetBootTime() == 0 {
			return "", errors.New("Host.boot_time is 0")
		}
		ok, err := CompareSemverAtLeast(host.GetVersion(), 1, 18, 0)
		if err != nil || !ok {
			return "", fmt.Errorf("Host.version %q must be semver >= v1.18.0 (err=%v)", host.GetVersion(), err)
		}
		return fmt.Sprintf("platform=%s arch=%s version=%s cpus=%d mem=%dMiB disk=%dGiB",
			host.GetPlatform(), host.GetArch(), host.GetVersion(), len(host.GetCpu()),
			host.GetMemTotal()/(1024*1024), host.GetDiskTotal()/(1024*1024*1024)), nil
	})

	// 2. RequestTask stream attach
	runCheck("RequestTask.Attach", func(c context.Context) (string, error) {
		if err := srv.WaitTaskStreamReady(c); err != nil {
			return "", err
		}
		return "stream attached", nil
	})

	// 3. ReportSystemState lockstep stream (>= 2 ticks)
	runCheck("ReportSystemState.Lockstep", func(c context.Context) (string, error) {
		states, err := srv.WaitStates(c, 2)
		if err != nil {
			return "", err
		}
		for i, st := range states {
			if err := ValidateStateFinite(st); err != nil {
				return "", fmt.Errorf("tick %d: %w", i, err)
			}
			if st.GetCpu() < 0 || st.GetCpu() > 100.01 {
				return "", fmt.Errorf("tick %d: cpu=%.2f out of [0,100]", i, st.GetCpu())
			}
			if st.GetMemUsed() == 0 {
				return "", fmt.Errorf("tick %d: mem_used is 0", i)
			}
			if st.GetDiskUsed() == 0 {
				return "", fmt.Errorf("tick %d: disk_used is 0", i)
			}
			if st.GetUptime() == 0 {
				return "", fmt.Errorf("tick %d: uptime is 0", i)
			}
		}
		last := states[len(states)-1]
		return fmt.Sprintf("2 lockstep ticks acked (cpu=%.1f%% mem=%dMiB uptime=%ds)",
			last.GetCpu(), last.GetMemUsed()/(1024*1024), last.GetUptime()), nil
	})

	// 4. ReportGeoIP
	runCheck("ReportGeoIP", func(c context.Context) (string, error) {
		geo, err := srv.WaitGeoIP(c)
		if err != nil {
			return "", err
		}
		gotV4 := geo.GetIp().GetIpv4()
		gotV6 := geo.GetIp().GetIpv6()
		if opts.IPAPIURL != "" && gotV4 != testGeoIPv4 {
			return "", fmt.Errorf("expected ipv4=%q from local custom_ip_api, got ipv4=%q ipv6=%q", testGeoIPv4, gotV4, gotV6)
		}
		return fmt.Sprintf("ipv4=%q ipv6=%q use6=%v", gotV4, gotV6, geo.GetUse6()), nil
	})

	// 5. Keepalive (type=7)
	runCheck("Task.Keepalive", func(c context.Context) (string, error) {
		id := allocID()
		res, err := srv.SendTaskAndWait(c, &pb.Task{Id: id, Type: TaskTypeKeepalive})
		if err != nil {
			return "", err
		}
		if res.GetId() != id || res.GetType() != TaskTypeKeepalive {
			return "", fmt.Errorf("keepalive mismatch: got id=%d type=%d", res.GetId(), res.GetType())
		}
		return fmt.Sprintf("id=%d echoed", id), nil
	})

	// 6. HTTPGet (type=1): HTTP 200, 302 no-redirect, 500 error, HTTPS Go NotAfter layout
	runCheck("Task.HTTPGet", func(c context.Context) (string, error) {
		var redirectFollowed atomic.Bool
		var gotUA atomic.Value
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/ok":
				gotUA.Store(r.Header.Get("User-Agent"))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("hello-http"))
			case "/redirect":
				w.Header().Set("Location", "/must-not-follow")
				w.WriteHeader(http.StatusFound)
			case "/must-not-follow":
				redirectFollowed.Store(true)
				w.WriteHeader(http.StatusOK)
			case "/err500":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("boom"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer httpSrv.Close()

		// 200 OK
		resOK, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeHTTPGet, Data: httpSrv.URL + "/ok"})
		if err != nil {
			return "", err
		}
		if !resOK.GetSuccessful() {
			return "", fmt.Errorf("HTTP 200 expected successful=true, got false (data=%q)", resOK.GetData())
		}
		if resOK.GetDelay() < 0 || resOK.GetDelay() > 15000 {
			return "", fmt.Errorf("HTTP 200 delay=%v ms out of expected range", resOK.GetDelay())
		}
		if ua, _ := gotUA.Load().(string); ua != "nezha-agent/1.0" {
			return "", fmt.Errorf("HTTPGet User-Agent = %q, want %q", ua, "nezha-agent/1.0")
		}

		// 302 Redirect MUST NOT be followed
		resRedir, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeHTTPGet, Data: httpSrv.URL + "/redirect"})
		if err != nil {
			return "", err
		}
		if !resRedir.GetSuccessful() {
			return "", fmt.Errorf("HTTP 302 expected successful=true (200..399), got false (data=%q)", resRedir.GetData())
		}
		if redirectFollowed.Load() {
			return "", errors.New("HTTPGet followed 302 redirect (redirects MUST be disabled)")
		}

		// 500 Internal Server Error
		res500, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeHTTPGet, Data: httpSrv.URL + "/err500"})
		if err != nil {
			return "", err
		}
		if res500.GetSuccessful() {
			return "", errors.New("HTTP 500 expected successful=false, got true")
		}
		if !strings.Contains(res500.GetData(), "500") {
			return "", fmt.Errorf("HTTP 500 error data %q does not mention 500", res500.GetData())
		}

		// HTTPS Certificate Issuer|NotAfter exact Go layout check
		var httpsDetail string
		if opts.CertBundle != nil {
			httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("hello-https"))
			}))
			httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{opts.CertBundle.TLSCert}}
			httpsSrv.StartTLS()
			defer httpsSrv.Close()

			resTLS, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeHTTPGet, Data: httpsSrv.URL})
			if err != nil {
				return "", err
			}
			if !resTLS.GetSuccessful() {
				return "", fmt.Errorf("HTTPS 200 failed: %q", resTLS.GetData())
			}
			parts := strings.SplitN(resTLS.GetData(), "|", 3)
			if len(parts) != 2 {
				return "", fmt.Errorf("HTTPS TaskResult.data = %q, want '<IssuerCN>|<NotAfter>'", resTLS.GetData())
			}
			if parts[0] != opts.CertBundle.IssuerCN {
				return "", fmt.Errorf("HTTPS IssuerCN = %q, want %q", parts[0], opts.CertBundle.IssuerCN)
			}
			parsedExpiry, parseErr := time.Parse(goCertTimeLayout, parts[1])
			if parseErr != nil {
				return "", fmt.Errorf("HTTPS NotAfter %q failed Go layout %q: %v", parts[1], goCertTimeLayout, parseErr)
			}
			if !parsedExpiry.Equal(opts.CertBundle.NotAfter) {
				return "", fmt.Errorf("HTTPS NotAfter parsed %v, want %v", parsedExpiry, opts.CertBundle.NotAfter)
			}
			httpsDetail = fmt.Sprintf("https=%q", resTLS.GetData())
		}

		return fmt.Sprintf("200=%.2fms 302=no-follow 500=rejected %s", resOK.GetDelay(), httpsDetail), nil
	})

	// 7. TCPPing (type=3)
	runCheck("Task.TCPPing", func(c context.Context) (string, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		openAddr := ln.Addr().String()
		resOpen, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeTCPPing, Data: openAddr})
		_ = ln.Close()
		if err != nil {
			return "", err
		}
		if !resOpen.GetSuccessful() {
			return "", fmt.Errorf("TCPPing to open listener failed: %q", resOpen.GetData())
		}
		if resOpen.GetDelay() < 0 || resOpen.GetDelay() > 10000 {
			return "", fmt.Errorf("TCPPing delay=%v ms out of range", resOpen.GetDelay())
		}

		// Closed port check (use now-closed port)
		resClosed, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeTCPPing, Data: openAddr})
		if err != nil {
			return "", err
		}
		if resClosed.GetSuccessful() {
			return "", errors.New("TCPPing to closed port expected successful=false")
		}
		return fmt.Sprintf("open=%.2fms closed=failed", resOpen.GetDelay()), nil
	})

	// 8. Command (type=4) — delay MUST be in seconds!
	runCheck("Task.Command", func(c context.Context) (string, error) {
		resOK, err := srv.SendTaskAndWait(c, &pb.Task{
			Id:   allocID(),
			Type: TaskTypeCommand,
			Data: "sleep 0.25 && printf 'hello-nezha-cmd'",
		})
		if err != nil {
			return "", err
		}
		if !resOK.GetSuccessful() {
			return "", fmt.Errorf("Command expected successful=true, got false (data=%q)", resOK.GetData())
		}
		if resOK.GetData() != "hello-nezha-cmd" {
			return "", fmt.Errorf("Command stdout = %q, want %q", resOK.GetData(), "hello-nezha-cmd")
		}
		// Crucial unit check: 250ms sleep => ~0.25s; if wrongly reported in ms it would be >= 200!
		if resOK.GetDelay() < 0.15 || resOK.GetDelay() > 20.0 {
			return "", fmt.Errorf("Command delay=%v (must be in SECONDS around 0.25s, NOT milliseconds!)", resOK.GetDelay())
		}

		resFail, err := srv.SendTaskAndWait(c, &pb.Task{
			Id:   allocID(),
			Type: TaskTypeCommand,
			Data: "printf 'cmd-err-out' && exit 7",
		})
		if err != nil {
			return "", err
		}
		if resFail.GetSuccessful() {
			return "", errors.New("Command with exit 7 expected successful=false")
		}
		if !strings.Contains(resFail.GetData(), "cmd-err-out") {
			return "", fmt.Errorf("Command failure data %q missing stdout", resFail.GetData())
		}
		return fmt.Sprintf("stdout=ok delay=%.3fs (seconds verified) nonzero=rejected", resOK.GetDelay()), nil
	})

	// 9. ReportConfig + ApplyConfig / ServerTransferApply validation gates
	runCheck("Task.ConfigRPCs.Validation", func(c context.Context) (string, error) {
		resCfg, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeReportConfig})
		if err != nil {
			return "", err
		}
		if !resCfg.GetSuccessful() {
			return "", fmt.Errorf("ReportConfig failed: %q", resCfg.GetData())
		}
		var cfgMap map[string]any
		if err := json.Unmarshal([]byte(resCfg.GetData()), &cfgMap); err != nil {
			return "", fmt.Errorf("ReportConfig returned invalid JSON: %w (%q)", err, resCfg.GetData())
		}
		for _, k := range []string{"server", "client_secret", "uuid", "report_delay"} {
			if _, exists := cfgMap[k]; !exists {
				return "", fmt.Errorf("ReportConfig JSON missing key %q", k)
			}
		}
		// STEALTH_SPEC.md §5: SDK-only stealth keys MUST NEVER leak into ReportConfig!
		for _, forbidden := range []string{"doh", "doh_servers", "doh_fallback_system_dns", "hide_sni", "sni", "sni_fallback"} {
			if _, leaked := cfgMap[forbidden]; leaked {
				return "", fmt.Errorf("ReportConfig JSON leaked SDK-only stealth key %q", forbidden)
			}
		}

		// ApplyConfig MUST reject client_secret mutation
		resSecretMut, err := srv.SendTaskAndWait(c, &pb.Task{
			Id:   allocID(),
			Type: TaskTypeApplyConfig,
			Data: `{"client_secret":"mutated-not-allowed"}`,
		})
		if err != nil {
			return "", err
		}
		if resSecretMut.GetSuccessful() {
			return "", errors.New("ApplyConfig allowed client_secret mutation (MUST reject)")
		}

		// ServerTransferApply MUST reject invalid secret length
		resShort, err := srv.SendTaskAndWait(c, &pb.Task{
			Id:   allocID(),
			Type: TaskTypeServerTransferApply,
			Data: `{"client_secret":"too-short","tls":true,"insecure_tls":false}`,
		})
		if err != nil {
			return "", err
		}
		if resShort.GetSuccessful() {
			return "", errors.New("ServerTransferApply accepted non-32-char secret")
		}

		// ServerTransferApply MUST reject plaintext (tls=false)
		resPlain, err := srv.SendTaskAndWait(c, &pb.Task{
			Id:   allocID(),
			Type: TaskTypeServerTransferApply,
			Data: `{"client_secret":"0123456789abcdef0123456789ABCDEF","tls":false,"insecure_tls":false}`,
		})
		if err != nil {
			return "", err
		}
		if resPlain.GetSuccessful() {
			return "", errors.New("ServerTransferApply accepted tls=false")
		}

		// ServerTransferApply MUST reject insecure_tls=true
		resInsec, err := srv.SendTaskAndWait(c, &pb.Task{
			Id:   allocID(),
			Type: TaskTypeServerTransferApply,
			Data: `{"client_secret":"0123456789abcdef0123456789ABCDEF","tls":true,"insecure_tls":true}`,
		})
		if err != nil {
			return "", err
		}
		if resInsec.GetSuccessful() {
			return "", errors.New("ServerTransferApply accepted insecure_tls=true")
		}

		return "ReportConfig=ok ApplyConfig(secret-reject)=ok Transfer(gates)=ok", nil
	})

	// 10. MCP Exec (type=15)
	runCheck("MCP.Exec", func(c context.Context) (string, error) {
		// Direct exec without shell expansion
		reqJSON, _ := json.Marshal(map[string]any{
			"cmd":  "/bin/echo",
			"args": []string{"hello", "$HOME", "world"},
		})
		res, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeExec, Data: string(reqJSON)})
		if err != nil {
			return "", err
		}
		if !res.GetSuccessful() {
			return "", fmt.Errorf("MCP Exec envelope successful=false: %q", res.GetData())
		}
		var out struct {
			ExitCode        int    `json:"exit_code"`
			Stdout          string `json:"stdout"`
			Stderr          string `json:"stderr"`
			DurationMs      int64  `json:"duration_ms"`
			StdoutTruncated bool   `json:"stdout_truncated"`
			Error           string `json:"error"`
		}
		if err := json.Unmarshal([]byte(res.GetData()), &out); err != nil {
			return "", fmt.Errorf("MCP Exec response JSON invalid: %w (%q)", err, res.GetData())
		}
		if out.Error != "" || out.ExitCode != 0 || out.Stdout != "hello $HOME world\n" {
			return "", fmt.Errorf("MCP Exec unexpected output: %+v", out)
		}

		// Truncation test
		truncReq, _ := json.Marshal(map[string]any{
			"cmd":              "/bin/echo",
			"args":             []string{"0123456789abcdefghijklmnopqrstuvwxyz"},
			"max_output_bytes": 12,
		})
		resTrunc, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeExec, Data: string(truncReq)})
		if err != nil {
			return "", err
		}
		var outTrunc struct {
			Stdout          string `json:"stdout"`
			StdoutTruncated bool   `json:"stdout_truncated"`
		}
		if err := json.Unmarshal([]byte(resTrunc.GetData()), &outTrunc); err != nil {
			return "", err
		}
		if !outTrunc.StdoutTruncated || len(outTrunc.Stdout) > 12 {
			return "", fmt.Errorf("MCP Exec truncation failed: truncated=%v len=%d", outTrunc.StdoutTruncated, len(outTrunc.Stdout))
		}

		// Malformed JSON -> envelope successful=false
		resBad, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeExec, Data: "{bad-json"})
		if err != nil {
			return "", err
		}
		if resBad.GetSuccessful() {
			return "", errors.New("MCP malformed JSON expected TaskResult.successful=false")
		}
		return "direct-exec=ok no-shell-expand=ok truncation=ok bad-json=rejected", nil
	})

	// 11. MCP FsWrite / FsRead / FsList / FsDelete (types 16..19)
	runCheck("MCP.FsCRUD", func(c context.Context) (string, error) {
		mcpDir := filepath.Join(opts.WorkDir, "mcp-crud", "sub")
		filePath := filepath.Join(mcpDir, "demo.txt")
		dotPath := filepath.Join(mcpDir, ".hidden")

		// FsWrite create
		initial := "hello-mcp-world!"
		initialSum := sha256Hex([]byte(initial))
		wReq, _ := json.Marshal(map[string]any{
			"path":        filePath,
			"content":     initial,
			"encoding":    "utf8",
			"mode":        "0640",
			"create_dirs": true,
		})
		resW, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsWrite, Data: string(wReq)})
		if err != nil {
			return "", err
		}
		if !resW.GetSuccessful() {
			return "", fmt.Errorf("FsWrite envelope failed: %q", resW.GetData())
		}
		var wOut struct {
			Size   int64  `json:"size"`
			Sha256 string `json:"sha256"`
			Error  string `json:"error"`
		}
		if err := json.Unmarshal([]byte(resW.GetData()), &wOut); err != nil {
			return "", err
		}
		if wOut.Error != "" || wOut.Size != int64(len(initial)) || wOut.Sha256 != initialSum {
			return "", fmt.Errorf("FsWrite unexpected response: %+v", wOut)
		}

		// FsWrite optimistic lock mismatch
		wBadMatch, _ := json.Marshal(map[string]any{
			"path":            filePath,
			"content":         "should-not-write",
			"if_match_sha256": strings.Repeat("0", 64),
		})
		resBM, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsWrite, Data: string(wBadMatch)})
		if err != nil {
			return "", err
		}
		var bmOut struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal([]byte(resBM.GetData()), &bmOut)
		if !resBM.GetSuccessful() || bmOut.Error == "" {
			return "", fmt.Errorf("FsWrite mismatch expected envelope ok + JSON error, got ok=%v data=%q", resBM.GetSuccessful(), resBM.GetData())
		}

		// FsWrite optimistic lock match
		updated := "updated-mcp-data"
		wMatch, _ := json.Marshal(map[string]any{
			"path":            filePath,
			"content":         updated,
			"if_match_sha256": initialSum,
		})
		resM, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsWrite, Data: string(wMatch)})
		if err != nil {
			return "", err
		}
		var mOut struct {
			Size   int64  `json:"size"`
			Sha256 string `json:"sha256"`
			Error  string `json:"error"`
		}
		_ = json.Unmarshal([]byte(resM.GetData()), &mOut)
		if mOut.Error != "" || mOut.Sha256 != sha256Hex([]byte(updated)) {
			return "", fmt.Errorf("FsWrite if_match match failed: %+v", mOut)
		}

		// FsWrite root guard
		wRoot, _ := json.Marshal(map[string]any{"path": "/", "content": "nope"})
		resRootW, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsWrite, Data: string(wRoot)})
		if err != nil {
			return "", err
		}
		var rootWOut struct{ Error string `json:"error"` }
		_ = json.Unmarshal([]byte(resRootW.GetData()), &rootWOut)
		if !resRootW.GetSuccessful() || rootWOut.Error == "" {
			return "", fmt.Errorf("FsWrite root guard failed: ok=%v data=%q", resRootW.GetSuccessful(), resRootW.GetData())
		}

		// FsRead slice utf8
		rReq, _ := json.Marshal(map[string]any{
			"path":     filePath,
			"offset":   8,
			"length":   3,
			"encoding": "utf8",
		})
		resR, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsRead, Data: string(rReq)})
		if err != nil {
			return "", err
		}
		var rOut struct {
			Content   string `json:"content"`
			Encoding  string `json:"encoding"`
			Size      int64  `json:"size"`
			Sha256    string `json:"sha256"`
			Truncated bool   `json:"truncated"`
			Error     string `json:"error"`
		}
		if err := json.Unmarshal([]byte(resR.GetData()), &rOut); err != nil {
			return "", err
		}
		if rOut.Error != "" || rOut.Content != "mcp" || !rOut.Truncated || rOut.Sha256 != sha256Hex([]byte("mcp")) {
			return "", fmt.Errorf("FsRead slice unexpected: %+v", rOut)
		}

		// FsRead base64 full
		rB64, _ := json.Marshal(map[string]any{"path": filePath, "encoding": "base64"})
		resB64, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsRead, Data: string(rB64)})
		if err != nil {
			return "", err
		}
		var b64Out struct {
			Content   string `json:"content"`
			Truncated bool   `json:"truncated"`
			Error     string `json:"error"`
		}
		_ = json.Unmarshal([]byte(resB64.GetData()), &b64Out)
		decoded, decErr := base64.StdEncoding.DecodeString(b64Out.Content)
		if decErr != nil || string(decoded) != updated || b64Out.Truncated || b64Out.Error != "" {
			return "", fmt.Errorf("FsRead base64 failed: err=%v out=%+v", decErr, b64Out)
		}

		// FsList hidden vs visible
		if err := os.WriteFile(dotPath, []byte("secret"), 0o600); err != nil {
			return "", err
		}
		lReqNoHidden, _ := json.Marshal(map[string]any{"path": mcpDir, "show_hidden": false})
		resL1, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsList, Data: string(lReqNoHidden)})
		if err != nil {
			return "", err
		}
		type fsEntry struct {
			Name string `json:"name"`
			Type string `json:"type"`
			Size int64  `json:"size"`
			Mode string `json:"mode"`
		}
		var l1Out struct {
			Entries []fsEntry `json:"entries"`
			Error   string    `json:"error"`
		}
		if err := json.Unmarshal([]byte(resL1.GetData()), &l1Out); err != nil {
			return "", err
		}
		if l1Out.Error != "" || len(l1Out.Entries) != 1 || l1Out.Entries[0].Name != "demo.txt" || l1Out.Entries[0].Type != "file" {
			return "", fmt.Errorf("FsList(show_hidden=false) unexpected: %+v", l1Out)
		}

		lReqHidden, _ := json.Marshal(map[string]any{"path": mcpDir, "show_hidden": true})
		resL2, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsList, Data: string(lReqHidden)})
		if err != nil {
			return "", err
		}
		var l2Out struct {
			Entries []fsEntry `json:"entries"`
			Error   string    `json:"error"`
		}
		_ = json.Unmarshal([]byte(resL2.GetData()), &l2Out)
		if l2Out.Error != "" || len(l2Out.Entries) != 2 {
			return "", fmt.Errorf("FsList(show_hidden=true) expected 2 entries, got %+v", l2Out)
		}

		// FsDelete root guard
		dRoot, _ := json.Marshal(map[string]any{"path": "/", "recursive": true})
		resDRoot, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsDelete, Data: string(dRoot)})
		if err != nil {
			return "", err
		}
		var dRootOut struct{ Error string `json:"error"` }
		_ = json.Unmarshal([]byte(resDRoot.GetData()), &dRootOut)
		if !resDRoot.GetSuccessful() || dRootOut.Error == "" {
			return "", fmt.Errorf("FsDelete root guard failed: ok=%v data=%q", resDRoot.GetSuccessful(), resDRoot.GetData())
		}

		// FsDelete non-recursive on dir -> error
		dDir, _ := json.Marshal(map[string]any{"path": mcpDir, "recursive": false})
		resDDir, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsDelete, Data: string(dDir)})
		if err != nil {
			return "", err
		}
		var dDirOut struct{ Error string `json:"error"` }
		_ = json.Unmarshal([]byte(resDDir.GetData()), &dDirOut)
		if !resDDir.GetSuccessful() || dDirOut.Error == "" {
			return "", fmt.Errorf("FsDelete non-recursive dir should error, got %q", resDDir.GetData())
		}

		// FsDelete single file
		dFile, _ := json.Marshal(map[string]any{"path": dotPath, "recursive": false})
		resDFile, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsDelete, Data: string(dFile)})
		if err != nil {
			return "", err
		}
		var dFileOut struct {
			DeletedCount int    `json:"deleted_count"`
			Error        string `json:"error"`
		}
		_ = json.Unmarshal([]byte(resDFile.GetData()), &dFileOut)
		if dFileOut.Error != "" || dFileOut.DeletedCount != 1 {
			return "", fmt.Errorf("FsDelete single file failed: %+v", dFileOut)
		}

		// FsDelete recursive dir
		dRec, _ := json.Marshal(map[string]any{"path": filepath.Join(opts.WorkDir, "mcp-crud"), "recursive": true})
		resDRec, err := srv.SendTaskAndWait(c, &pb.Task{Id: allocID(), Type: TaskTypeFsDelete, Data: string(dRec)})
		if err != nil {
			return "", err
		}
		var dRecOut struct {
			DeletedCount int    `json:"deleted_count"`
			Error        string `json:"error"`
		}
		_ = json.Unmarshal([]byte(resDRec.GetData()), &dRecOut)
		if dRecOut.Error != "" || dRecOut.DeletedCount < 2 {
			return "", fmt.Errorf("FsDelete recursive failed: %+v", dRecOut)
		}

		return "FsWrite(if_match+root)=ok FsRead(slice+b64)=ok FsList(hidden)=ok FsDelete(guards+rec)=ok", nil
	})

	// 12. IOStream: NAT proxy roundtrip (type=9)
	runCheck("IOStream.NAT", func(c context.Context) (string, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("ECHO:" + line))
		}()

		streamID := "interop-nat-1"
		doneCh := srv.RegisterIOStream(streamID, func(stream pb.NezhaService_IOStreamServer, gotID string) error {
			// Send empty keepalive frame first to verify agent ignores it
			if err := stream.Send(&pb.IOStreamData{Data: nil}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: []byte("ping-nat-interop\n")}); err != nil {
				return err
			}
			var got bytes.Buffer
			want := "ECHO:ping-nat-interop\n"
			for got.Len() < len(want) {
				frame, err := RecvNonEmpty(stream)
				if err != nil {
					return fmt.Errorf("NAT recv: %w (accumulated %q)", err, got.String())
				}
				got.Write(frame)
			}
			if !strings.HasPrefix(got.String(), want) {
				return fmt.Errorf("NAT echoed %q, want prefix %q", got.String(), want)
			}
			return nil
		})

		payload, _ := json.Marshal(map[string]string{
			"StreamID": streamID,
			"Host":     ln.Addr().String(),
		})
		if err := srv.SendTaskNoResult(&pb.Task{Id: allocID(), Type: TaskTypeNAT, Data: string(payload)}); err != nil {
			return "", err
		}
		select {
		case err := <-doneCh:
			if err != nil {
				return "", err
			}
			return "attach=FF05FF05 keepalive-ignored echo=ok", nil
		case <-c.Done():
			return "", fmt.Errorf("NAT timed out: %w", c.Err())
		}
	})

	// 13. IOStream: FM v1 + v2 list/download/upload + upload error drain (type=11)
	runCheck("IOStream.FM.v1v2", func(c context.Context) (string, error) {
		fmDir := filepath.Join(opts.WorkDir, "fm-test")
		if err := os.MkdirAll(filepath.Join(fmDir, "nested"), 0o755); err != nil {
			return "", err
		}
		sampleContent := []byte("FM-SAMPLE-CONTENT-12345")
		if err := os.WriteFile(filepath.Join(fmDir, "sample.txt"), sampleContent, 0o644); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(fmDir, "empty.txt"), nil, 0o644); err != nil {
			return "", err
		}

		streamID := "interop-fm-1"
		doneCh := srv.RegisterIOStream(streamID, func(stream pb.NezhaService_IOStreamServer, _ string) error {
			// 0. Empty keepalive
			if err := stream.Send(&pb.IOStreamData{}); err != nil {
				return err
			}

			// 1. v1 List (0x00 || path)
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x00}, []byte(fmDir)...)}); err != nil {
				return err
			}
			v1ListFrame, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM v1 list recv: %w", err)
			}
			v1Entries, err := parseFMv1List(v1ListFrame, fmDir)
			if err != nil {
				return fmt.Errorf("FM v1 list parse: %w", err)
			}
			if isDir, ok := v1Entries["sample.txt"]; !ok || isDir {
				return fmt.Errorf("FM v1 list missing file sample.txt: %v", v1Entries)
			}
			if isDir, ok := v1Entries["nested"]; !ok || !isDir {
				return fmt.Errorf("FM v1 list missing dir nested: %v", v1Entries)
			}

			// 2. v1 Download (0x01 || path)
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x01}, []byte(filepath.Join(fmDir, "sample.txt"))...)}); err != nil {
				return err
			}
			hdr, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM v1 dl header recv: %w", err)
			}
			if len(hdr) != 12 || string(hdr[:4]) != "NZTD" {
				return fmt.Errorf("FM v1 dl header = %x, want 12-byte NZTD", hdr)
			}
			dlSize := binary.BigEndian.Uint64(hdr[4:12])
			if dlSize != uint64(len(sampleContent)) {
				return fmt.Errorf("FM v1 dl size = %d, want %d", dlSize, len(sampleContent))
			}
			var v1Body bytes.Buffer
			for uint64(v1Body.Len()) < dlSize {
				chunk, err := RecvNonEmpty(stream)
				if err != nil {
					return fmt.Errorf("FM v1 dl chunk recv: %w", err)
				}
				v1Body.Write(chunk)
			}
			if !bytes.Equal(v1Body.Bytes(), sampleContent) {
				return fmt.Errorf("FM v1 dl body = %q, want %q", v1Body.String(), string(sampleContent))
			}

			// 3. v2 Hello negotiation (0x03 0x02 -> NZHI 0x02)
			if err := stream.Send(&pb.IOStreamData{Data: []byte{0x03, 0x02}}); err != nil {
				return err
			}
			hi, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM hello recv: %w", err)
			}
			if !bytes.Equal(hi, []byte{'N', 'Z', 'H', 'I', 0x02}) {
				return fmt.Errorf("FM hello reply = %x, want NZHI 0x02", hi)
			}

			// 4. v2 List (0x00 || path -> NZL2)
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x00}, []byte(fmDir)...)}); err != nil {
				return err
			}
			v2Entries := make(map[string]bool)
			for {
				page, err := RecvNonEmpty(stream)
				if err != nil {
					return fmt.Errorf("FM v2 list recv: %w", err)
				}
				last, entries, err := parseFMv2List(page, fmDir)
				if err != nil {
					return fmt.Errorf("FM v2 list parse: %w", err)
				}
				for k, v := range entries {
					v2Entries[k] = v
				}
				if last {
					break
				}
			}
			if !hasKey(v2Entries, "sample.txt") || !hasKey(v2Entries, "empty.txt") || !v2Entries["nested"] {
				return fmt.Errorf("FM v2 list entries mismatch: %v", v2Entries)
			}

			// 5. v2 Download 0-byte file (NZTD(0) -> NZDE(0))
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x01}, []byte(filepath.Join(fmDir, "empty.txt"))...)}); err != nil {
				return err
			}
			zHdr, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM v2 0-byte dl hdr: %w", err)
			}
			if len(zHdr) != 12 || string(zHdr[:4]) != "NZTD" || binary.BigEndian.Uint64(zHdr[4:12]) != 0 {
				return fmt.Errorf("FM v2 0-byte NZTD = %x, want NZTD(0)", zHdr)
			}
			zEnd, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM v2 0-byte dl end: %w", err)
			}
			if len(zEnd) != 12 || string(zEnd[:4]) != "NZDE" || binary.BigEndian.Uint64(zEnd[4:12]) != 0 {
				return fmt.Errorf("FM v2 0-byte NZDE = %x, want NZDE(0)", zEnd)
			}

			// 6. v2 Download non-empty (NZTD -> NZDC* -> NZDE)
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x01}, []byte(filepath.Join(fmDir, "sample.txt"))...)}); err != nil {
				return err
			}
			dlHdr, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM v2 dl hdr: %w", err)
			}
			if len(dlHdr) != 12 || string(dlHdr[:4]) != "NZTD" || binary.BigEndian.Uint64(dlHdr[4:12]) != uint64(len(sampleContent)) {
				return fmt.Errorf("FM v2 dl NZTD mismatch: %x", dlHdr)
			}
			var v2Body bytes.Buffer
			for {
				f, err := RecvNonEmpty(stream)
				if err != nil {
					return fmt.Errorf("FM v2 dl frame: %w", err)
				}
				if len(f) < 4 {
					return fmt.Errorf("FM v2 dl short frame: %x", f)
				}
				magic := string(f[:4])
				if magic == "NZDC" {
					v2Body.Write(f[4:])
				} else if magic == "NZDE" {
					if len(f) != 12 || binary.BigEndian.Uint64(f[4:12]) != uint64(len(sampleContent)) {
						return fmt.Errorf("FM v2 dl NZDE mismatch: %x", f)
					}
					break
				} else {
					return fmt.Errorf("FM v2 dl unexpected magic %q (expected NZDC or NZDE)", magic)
				}
			}
			if !bytes.Equal(v2Body.Bytes(), sampleContent) {
				return fmt.Errorf("FM v2 dl body = %q, want %q", v2Body.String(), string(sampleContent))
			}

			// 7. Upload OK (0x02 || uint64_be(size) || path -> chunks -> NZUP)
			uploadPath := filepath.Join(fmDir, "uploaded.bin")
			uploadData := []byte("0123456789abcdefghij") // 20 bytes
			upHdr := make([]byte, 9+len(uploadPath))
			upHdr[0] = 0x02
			binary.BigEndian.PutUint64(upHdr[1:9], uint64(len(uploadData)))
			copy(upHdr[9:], uploadPath)
			if err := stream.Send(&pb.IOStreamData{Data: upHdr}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: uploadData[:8]}); err != nil {
				return err
			}
			// Interleave an empty keepalive mid-upload!
			if err := stream.Send(&pb.IOStreamData{}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: uploadData[8:]}); err != nil {
				return err
			}
			upAck, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM upload ack: %w", err)
			}
			if !bytes.Equal(upAck, []byte("NZUP")) {
				return fmt.Errorf("FM upload ack = %x, want NZUP", upAck)
			}
			gotDisk, err := os.ReadFile(uploadPath)
			if err != nil || !bytes.Equal(gotDisk, uploadData) {
				return fmt.Errorf("FM uploaded file mismatch: err=%v got=%q", err, string(gotDisk))
			}

			// 8. Upload ERROR DRAIN (CRITICAL): target dir doesn't exist; body chunk 2 starts with 0x00!
			badUploadPath := filepath.Join(fmDir, "no-such-dir", "fail.bin")
			chunk1 := bytes.Repeat([]byte{'A'}, 32)
			chunk2 := append([]byte{0x00}, []byte(fmDir)...)
			totalBad := uint64(len(chunk1) + len(chunk2))
			badHdr := make([]byte, 9+len(badUploadPath))
			badHdr[0] = 0x02
			binary.BigEndian.PutUint64(badHdr[1:9], totalBad)
			copy(badHdr[9:], badUploadPath)
			if err := stream.Send(&pb.IOStreamData{Data: badHdr}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: chunk1}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: chunk2}); err != nil {
				return err
			}
			errFrame, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM upload error drain recv: %w", err)
			}
			if len(errFrame) < 4 || string(errFrame[:4]) != "NERR" {
				return fmt.Errorf("FM upload error expected NERR, got %x", errFrame)
			}
			// Now send a fresh hello — if chunk2 wasn't drained, the agent would emit NZL2 instead of NZHI!
			if err := stream.Send(&pb.IOStreamData{Data: []byte{0x03, 0x02}}); err != nil {
				return err
			}
			postDrainHi, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("FM post-drain hello recv: %w", err)
			}
			if !bytes.Equal(postDrainHi, []byte{'N', 'Z', 'H', 'I', 0x02}) {
				return fmt.Errorf("FM post-drain framing desynced! got %x, want NZHI 0x02", postDrainHi)
			}
			return nil
		})

		payload, _ := json.Marshal(map[string]string{"StreamID": streamID})
		if err := srv.SendTaskNoResult(&pb.Task{Id: allocID(), Type: TaskTypeFM, Data: string(payload)}); err != nil {
			return "", err
		}
		select {
		case err := <-doneCh:
			if err != nil {
				return "", err
			}
			return "v1(NZFN+dl)=ok v2(NZHI+NZL2+0B+NZDC+NZDE)=ok upload+err-drain=ok", nil
		case <-c.Done():
			return "", fmt.Errorf("FM timed out: %w", c.Err())
		}
	})

	// 14. IOStream: MCP FsTransfer (type=20) — Upload, Download, Cap+1, Early Error
	runCheck("IOStream.FsTransfer", func(c context.Context) (string, error) {
		xferPath := filepath.Join(opts.WorkDir, "xfer-test.bin")
		xferPayload := []byte("FS-TRANSFER-PAYLOAD") // 19 bytes
		xferHashRaw := sha256.Sum256(xferPayload)
		xferHashHex := hex.EncodeToString(xferHashRaw[:])

		// 14a. Upload
		upID := "interop-xfer-up"
		upDone := srv.RegisterIOStream(upID, func(stream pb.NezhaService_IOStreamServer, _ string) error {
			nztu, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("upload NZTU recv: %w", err)
			}
			wantNZTU := make([]byte, 12)
			copy(wantNZTU[:4], "NZTU")
			binary.BigEndian.PutUint64(wantNZTU[4:12], uint64(len(xferPayload)))
			if !bytes.Equal(nztu, wantNZTU) {
				return fmt.Errorf("NZTU = %x, want %x", nztu, wantNZTU)
			}
			if err := stream.Send(&pb.IOStreamData{}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: xferPayload[:7]}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: xferPayload[7:]}); err != nil {
				return err
			}
			nzto, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("upload NZTO recv: %w", err)
			}
			wantNZTO := make([]byte, 44)
			copy(wantNZTO[:4], "NZTO")
			binary.BigEndian.PutUint64(wantNZTO[4:12], uint64(len(xferPayload)))
			copy(wantNZTO[12:44], xferHashRaw[:])
			if !bytes.Equal(nzto, wantNZTO) {
				return fmt.Errorf("upload NZTO = %x, want %x", nzto, wantNZTO)
			}
			// Verify clean EOF after NZTO (CloseSend before cancel!)
			if _, err := RecvNonEmpty(stream); !errors.Is(err, io.EOF) {
				return fmt.Errorf("upload expected clean EOF after NZTO, got %v", err)
			}
			return nil
		})
		upReq, _ := json.Marshal(map[string]any{
			"stream_id":       upID,
			"op":              "upload",
			"path":            xferPath,
			"size":            len(xferPayload),
			"expected_sha256": xferHashHex,
		})
		if err := srv.SendTaskNoResult(&pb.Task{Id: allocID(), Type: TaskTypeFsTransfer, Data: string(upReq)}); err != nil {
			return "", err
		}
		select {
		case err := <-upDone:
			if err != nil {
				return "", err
			}
		case <-c.Done():
			return "", fmt.Errorf("FsTransfer upload timed out: %w", c.Err())
		}
		diskBytes, err := os.ReadFile(xferPath)
		if err != nil || !bytes.Equal(diskBytes, xferPayload) {
			return "", fmt.Errorf("FsTransfer upload file mismatch: err=%v got=%q", err, string(diskBytes))
		}

		// 14b. Download
		dlID := "interop-xfer-dl"
		dlDone := srv.RegisterIOStream(dlID, func(stream pb.NezhaService_IOStreamServer, _ string) error {
			nztd, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("download NZTD recv: %w", err)
			}
			wantNZTD := make([]byte, 44)
			copy(wantNZTD[:4], "NZTD")
			binary.BigEndian.PutUint64(wantNZTD[4:12], uint64(len(xferPayload)))
			// bytes 12..44 MUST be 32 zero bytes
			if !bytes.Equal(nztd, wantNZTD) {
				return fmt.Errorf("download NZTD = %x (len=%d), want 44-byte %x", nztd, len(nztd), wantNZTD)
			}
			var body bytes.Buffer
			var nzto []byte
			for {
				f, err := RecvNonEmpty(stream)
				if err != nil {
					return fmt.Errorf("download frame recv: %w", err)
				}
				if len(f) < 4 {
					return fmt.Errorf("download short frame: %x", f)
				}
				switch string(f[:4]) {
				case "NZTC":
					if len(f) < 12 {
						return fmt.Errorf("download short NZTC: %x", f)
					}
					chunkLen := binary.BigEndian.Uint64(f[4:12])
					if uint64(len(f)-12) != chunkLen {
						return fmt.Errorf("NZTC declared len=%d, actual payload=%d", chunkLen, len(f)-12)
					}
					body.Write(f[12:])
				case "NZTO":
					nzto = f
				default:
					return fmt.Errorf("download unexpected frame magic %q", string(f[:4]))
				}
				if nzto != nil {
					break
				}
			}
			if !bytes.Equal(body.Bytes(), xferPayload) {
				return fmt.Errorf("download body = %q, want %q", body.String(), string(xferPayload))
			}
			wantNZTO := make([]byte, 44)
			copy(wantNZTO[:4], "NZTO")
			binary.BigEndian.PutUint64(wantNZTO[4:12], uint64(len(xferPayload)))
			copy(wantNZTO[12:44], xferHashRaw[:])
			if !bytes.Equal(nzto, wantNZTO) {
				return fmt.Errorf("download NZTO = %x, want %x", nzto, wantNZTO)
			}
			if _, err := RecvNonEmpty(stream); !errors.Is(err, io.EOF) {
				return fmt.Errorf("download expected clean EOF after NZTO, got %v", err)
			}
			return nil
		})
		dlReq, _ := json.Marshal(map[string]any{
			"stream_id": dlID,
			"op":        "download",
			"path":      xferPath,
		})
		if err := srv.SendTaskNoResult(&pb.Task{Id: allocID(), Type: TaskTypeFsTransfer, Data: string(dlReq)}); err != nil {
			return "", err
		}
		select {
		case err := <-dlDone:
			if err != nil {
				return "", err
			}
		case <-c.Done():
			return "", fmt.Errorf("FsTransfer download timed out: %w", c.Err())
		}

		// 14c. Cap+1 Rejection (size = 104857601 -> exact NZTE)
		capID := "interop-xfer-cap"
		capDone := srv.RegisterIOStream(capID, func(stream pb.NezhaService_IOStreamServer, _ string) error {
			f, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("cap+1 recv: %w", err)
			}
			want := append([]byte("NZTE"), []byte("size out of range: must be 0..100MiB")...)
			if !bytes.Equal(f, want) {
				return fmt.Errorf("cap+1 NZTE = %q (%x), want %q", string(f), f, string(want))
			}
			if _, err := RecvNonEmpty(stream); !errors.Is(err, io.EOF) {
				return fmt.Errorf("cap+1 expected clean EOF after NZTE, got %v", err)
			}
			return nil
		})
		capReq, _ := json.Marshal(map[string]any{
			"stream_id": capID,
			"op":        "upload",
			"path":      filepath.Join(opts.WorkDir, "too-big.bin"),
			"size":      104857601,
		})
		if err := srv.SendTaskNoResult(&pb.Task{Id: allocID(), Type: TaskTypeFsTransfer, Data: string(capReq)}); err != nil {
			return "", err
		}
		select {
		case err := <-capDone:
			if err != nil {
				return "", err
			}
		case <-c.Done():
			return "", fmt.Errorf("FsTransfer cap+1 timed out: %w", c.Err())
		}

		// 14d. Early-error fast-fail (op="invalid" -> MUST still attach + emit NZTE)
		earlyID := "interop-xfer-early"
		earlyDone := srv.RegisterIOStream(earlyID, func(stream pb.NezhaService_IOStreamServer, _ string) error {
			f, err := RecvNonEmpty(stream)
			if err != nil {
				return fmt.Errorf("early error recv: %w", err)
			}
			if len(f) < 4 || string(f[:4]) != "NZTE" {
				return fmt.Errorf("early error expected NZTE, got %x", f)
			}
			if _, err := RecvNonEmpty(stream); !errors.Is(err, io.EOF) {
				return fmt.Errorf("early error expected clean EOF after NZTE, got %v", err)
			}
			return nil
		})
		earlyReq, _ := json.Marshal(map[string]any{
			"stream_id": earlyID,
			"op":        "invalid",
			"path":      "/tmp/x",
		})
		if err := srv.SendTaskNoResult(&pb.Task{Id: allocID(), Type: TaskTypeFsTransfer, Data: string(earlyReq)}); err != nil {
			return "", err
		}
		select {
		case err := <-earlyDone:
			if err != nil {
				return "", err
			}
		case <-c.Done():
			return "", fmt.Errorf("FsTransfer early error timed out: %w", c.Err())
		}

		return "upload(NZTU+NZTO)=ok download(44B-NZTD+NZTC+NZTO)=ok cap+1=NZTE early-err=NZTE", nil
	})

	// 15. IOStream: TerminalGRPC (type=8)
	runCheck("IOStream.TerminalGRPC", func(c context.Context) (string, error) {
		streamID := "interop-term-1"
		doneCh := srv.RegisterIOStream(streamID, func(stream pb.NezhaService_IOStreamServer, _ string) error {
			// Empty keepalive
			if err := stream.Send(&pb.IOStreamData{}); err != nil {
				return err
			}
			// Resize (lowercase + PascalCase)
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x01}, []byte(`{"cols":100,"rows":30}`)...)}); err != nil {
				return err
			}
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x01}, []byte(`{"Cols":80,"Rows":24}`)...)}); err != nil {
				return err
			}
			// Stdin command using printf format split so PTY echo of input does NOT falsely match marker!
			if err := stream.Send(&pb.IOStreamData{Data: append([]byte{0x00}, []byte("printf 'NZ_TERM_%s\\n' INTEROP_OK\nexit\n")...)}); err != nil {
				return err
			}

			var out bytes.Buffer
			marker := "NZ_TERM_INTEROP_OK"
			deadline := time.After(12 * time.Second)
			recvCh := make(chan []byte, 32)
			errCh := make(chan error, 1)
			go func() {
				for {
					frame, err := RecvNonEmpty(stream)
					if err != nil {
						errCh <- err
						return
					}
					recvCh <- frame
				}
			}()

			for !strings.Contains(out.String(), marker) {
				select {
				case frame := <-recvCh:
					out.Write(frame)
				case err := <-errCh:
					if strings.Contains(out.String(), marker) {
						return nil
					}
					return fmt.Errorf("terminal stream closed before marker seen (err=%v, output=%q)", err, out.String())
				case <-deadline:
					return fmt.Errorf("timed out waiting for terminal marker %q (output=%q)", marker, out.String())
				}
			}
			return nil
		})

		payload, _ := json.Marshal(map[string]string{"StreamID": streamID})
		if err := srv.SendTaskNoResult(&pb.Task{Id: allocID(), Type: TaskTypeTerminalGRPC, Data: string(payload)}); err != nil {
			return "", err
		}
		select {
		case err := <-doneCh:
			if err != nil {
				return "", err
			}
			return "attach=FF05FF05 resize(lower+Pascal)=ok echo=ok", nil
		case <-c.Done():
			return "", fmt.Errorf("TerminalGRPC timed out: %w", c.Err())
		}
	})

	// 16. ApplyConfig delayed reload + pending ReportConfig guard
	if !opts.SkipApply {
		runCheck("Task.ApplyConfig.PendingGuard", func(c context.Context) (string, error) {
			resApply, err := srv.SendTaskAndWait(c, &pb.Task{
				Id:   allocID(),
				Type: TaskTypeApplyConfig,
				Data: `{"debug":true}`,
			})
			if err != nil {
				return "", err
			}
			if !resApply.GetSuccessful() {
				return "", fmt.Errorf("ApplyConfig valid update failed: %q", resApply.GetData())
			}
			resPending, err := srv.SendTaskAndWait(c, &pb.Task{
				Id:   allocID(),
				Type: TaskTypeReportConfig,
			})
			if err != nil {
				return "", err
			}
			if resPending.GetSuccessful() {
				return "", errors.New("ReportConfig succeeded while ApplyConfig 10s reload timer is pending")
			}
			if !strings.Contains(strings.ToLower(resPending.GetData()), "reload") {
				return "", fmt.Errorf("ReportConfig pending error = %q, expected reload-in-process message", resPending.GetData())
			}
			return fmt.Sprintf("apply=accepted pending-report-guard=%q", resPending.GetData()), nil
		})
	}

	// 17. Final Auth Header Audit & Zero IOStream TaskResult Leak Check
	runCheck("Audit.AuthHeadersAndProtocol", func(c context.Context) (string, error) {
		counts, violations, unexpected := srv.AuthReport()
		if len(violations) > 0 {
			return "", fmt.Errorf("auth/wire violations observed: %v", violations)
		}
		if len(unexpected) > 0 {
			return "", fmt.Errorf("IOStream tasks erroneously sent TaskResult on RequestTask: ids=%v", unexpected)
		}
		for _, rpcName := range []string{"ReportSystemInfo2", "ReportSystemState", "ReportGeoIP", "RequestTask", "IOStream"} {
			if counts[rpcName] == 0 {
				return "", fmt.Errorf("RPC %s was never authenticated/called", rpcName)
			}
		}
		return fmt.Sprintf("4-header auth verified on all 5 RPCs (info=%d state=%d geoip=%d task=%d io=%d)",
			counts["ReportSystemInfo2"], counts["ReportSystemState"], counts["ReportGeoIP"],
			counts["RequestTask"], counts["IOStream"]), nil
	})

	var failed []string
	for _, r := range results {
		if !r.Passed {
			failed = append(failed, fmt.Sprintf("%s: %v", r.Name, r.Err))
		}
	}
	if len(failed) > 0 {
		return results, fmt.Errorf("%d/%d checks failed:\n  - %s", len(failed), len(results), strings.Join(failed, "\n  - "))
	}
	return results, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hasKey(m map[string]bool, k string) bool {
	_, ok := m[k]
	return ok
}

func parseFMv1List(frame []byte, wantDir string) (map[string]bool, error) {
	if len(frame) < 8 || string(frame[:4]) != "NZFN" {
		return nil, fmt.Errorf("expected NZFN magic, got %x", frame)
	}
	dirLen := int(binary.BigEndian.Uint32(frame[4:8]))
	if len(frame) < 8+dirLen {
		return nil, fmt.Errorf("NZFN truncated dir: need %d got %d", 8+dirLen, len(frame))
	}
	gotDir := string(frame[8 : 8+dirLen])
	if filepath.Clean(gotDir) != filepath.Clean(wantDir) {
		return nil, fmt.Errorf("NZFN dir = %q, want %q", gotDir, wantDir)
	}
	entries := make(map[string]bool)
	pos := 8 + dirLen
	for pos < len(frame) {
		if pos+2 > len(frame) {
			return nil, fmt.Errorf("NZFN truncated entry header at %d", pos)
		}
		isDir := frame[pos] != 0
		nameLen := int(frame[pos+1])
		pos += 2
		if pos+nameLen > len(frame) {
			return nil, fmt.Errorf("NZFN truncated entry name at %d", pos)
		}
		name := string(frame[pos : pos+nameLen])
		pos += nameLen
		entries[name] = isDir
	}
	return entries, nil
}

func parseFMv2List(frame []byte, wantDir string) (bool, map[string]bool, error) {
	if len(frame) < 9 || string(frame[:4]) != "NZL2" {
		return false, nil, fmt.Errorf("expected NZL2 magic, got %x", frame)
	}
	flags := frame[4]
	dirLen := int(binary.BigEndian.Uint32(frame[5:9]))
	if len(frame) < 9+dirLen {
		return false, nil, fmt.Errorf("NZL2 truncated dir: need %d got %d", 9+dirLen, len(frame))
	}
	gotDir := string(frame[9 : 9+dirLen])
	if filepath.Clean(gotDir) != filepath.Clean(wantDir) {
		return false, nil, fmt.Errorf("NZL2 dir = %q, want %q", gotDir, wantDir)
	}
	entries := make(map[string]bool)
	pos := 9 + dirLen
	for pos < len(frame) {
		if pos+3 > len(frame) {
			return false, nil, fmt.Errorf("NZL2 truncated entry header at %d", pos)
		}
		isDir := frame[pos] != 0
		nameLen := int(binary.BigEndian.Uint16(frame[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > len(frame) {
			return false, nil, fmt.Errorf("NZL2 truncated entry name at %d", pos)
		}
		name := string(frame[pos : pos+nameLen])
		pos += nameLen
		entries[name] = isDir
	}
	return (flags & 0x01) != 0, entries, nil
}

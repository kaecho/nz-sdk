package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kaecho/nz-sdk/tests/interop/server"
)

const (
	testSecret       = "InteropTestSecret1234567890"
	testUUID         = "11111111-2222-4333-8444-555555555555"
	stealthRealHost  = "real.panel.test"
	stealthDecoyHost = "decoy.front.test"
	stealthWrongHost = "wrong.panel.test"
)

func main() {
	var (
		target      = flag.String("target", "", "Target SDK to verify: python | node | custom")
		agentCmd    = flag.String("agent-cmd", "", "Explicit command to launch agent (receives -c <config.yml>)")
		repoRoot    = flag.String("repo-root", "", "Path to nz-sdk repository root (auto-detected if empty)")
		timeout     = flag.Duration("timeout", 90*time.Second, "Overall interop suite timeout")
		skipTLS     = flag.Bool("skip-tls-check", false, "Skip the secondary TLS + insecure_tls handshake check")
		skipStealth = flag.Bool("skip-stealth", false, "Skip the stealth DoH & Hidden SNI wire checks")
		verbose     = flag.Bool("verbose", false, "Stream agent stdout/stderr live")
	)
	flag.Parse()

	if *target == "" && *agentCmd == "" {
		fmt.Fprintln(os.Stderr, "error: specify --target python|node or --agent-cmd <cmd>")
		os.Exit(2)
	}

	root := *repoRoot
	if root == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fatal(err)
		}
		root = detectRepoRoot(cwd)
	}

	cmdArgs, err := resolveAgentCommand(*target, *agentCmd, root)
	if err != nil {
		fatal(err)
	}

	fmt.Printf("=== Go Wire-Compatibility Interop Suite (target=%s) ===\n", labelOf(*target, *agentCmd))
	fmt.Printf("Agent command: %s\n", strings.Join(cmdArgs, " "))

	workDir, err := os.MkdirTemp("", "nz-sdk-interop-*")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(workDir)

	certBundle, err := server.GenerateTestCertBundle(workDir)
	if err != nil {
		fatal(err)
	}

	// Phase 1: Full plaintext gRPC + local HTTPS probe + all tasks & IOStream sub-protocols (17 checks)
	if err := runMainSuite(cmdArgs, workDir, certBundle, *timeout, *verbose); err != nil {
		fatal(err)
	}

	// Phase 2: TLS + insecure_tls handshake verification against self-signed TLS gRPC server (1 check)
	if !*skipTLS {
		if err := runTLSCheck(cmdArgs, workDir, certBundle, *verbose); err != nil {
			fatal(err)
		}
	}

	// Phase 3: Stealth Transport (RFC 8484 DoH + Hidden SNI + Decoy SNI + X.509 + SNI Fallback) (7 checks)
	if !*skipStealth {
		if err := runStealthSuite(cmdArgs, workDir, certBundle, *verbose); err != nil {
			fatal(err)
		}
	}

	fmt.Printf("=== ALL WIRE-COMPATIBILITY CHECKS PASSED (%s) ===\n", labelOf(*target, *agentCmd))
}

func runMainSuite(cmdArgs []string, workDir string, certBundle *server.CertBundle, timeout time.Duration, verbose bool) error {
	ipSrv := server.StartLocalIPAPIServer()
	defer ipSrv.Close()

	srv, err := server.NewInteropServer(server.ServerConfig{
		ExpectedSecret:    testSecret,
		ExpectedUUID:      testUUID,
		DashboardBootTime: 1700000123,
		GeoIPCountryCode:  "US",
	})
	if err != nil {
		return err
	}
	defer srv.Stop()

	cfgPath := filepath.Join(workDir, "config.yml")
	cfgYAML := fmt.Sprintf(`server: "%s"
client_secret: "%s"
uuid: "%s"
tls: false
insecure_tls: false
debug: false
report_delay: 1
ip_report_period: 30
custom_ip_api:
  - "%s"
disable_auto_update: true
disable_force_update: false
disable_command_execute: false
disable_nat: false
disable_send_query: false
`, srv.Addr(), testSecret, testUUID, ipSrv.URL+"/cdn-cgi/trace")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		return err
	}

	env := withTestCAEnv(certBundle.CAPath)

	proc, outBuf, err := startAgent(cmdArgs, cfgPath, nil, env, verbose)
	if err != nil {
		return err
	}
	defer stopAgent(proc)

	results, suiteErr := server.RunSuite(context.Background(), srv, server.SuiteOptions{
		WorkDir:    workDir,
		CertBundle: certBundle,
		IPAPIURL:   ipSrv.URL,
		Timeout:    timeout,
	})
	passed := 0
	for _, r := range results {
		if r.Passed {
			passed++
		}
	}
	fmt.Printf("Summary: %d/%d core checks passed\n", passed, len(results))
	if suiteErr != nil {
		if !verbose && outBuf.Len() > 0 {
			fmt.Fprintf(os.Stderr, "\n--- Agent Output ---\n%s\n--------------------\n", outBuf.String())
		}
		return suiteErr
	}
	return nil
}

func runTLSCheck(cmdArgs []string, workDir string, certBundle *server.CertBundle, verbose bool) error {
	tlsSrv, err := server.NewInteropServer(server.ServerConfig{
		ExpectedSecret:    testSecret,
		ExpectedUUID:      testUUID,
		DashboardBootTime: 1700000456,
		GeoIPCountryCode:  "US",
		TLSBundle:         certBundle,
	})
	if err != nil {
		return err
	}
	defer tlsSrv.Stop()

	cfgPath := filepath.Join(workDir, "config-tls.yml")
	cfgYAML := fmt.Sprintf(`server: "%s"
client_secret: "%s"
uuid: "%s"
tls: true
insecure_tls: true
report_delay: 1
ip_report_period: 30
disable_auto_update: true
`, tlsSrv.Addr(), testSecret, testUUID)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		return err
	}

	// Intentionally DO NOT set SSL_CERT_FILE / NODE_EXTRA_CA_CERTS so insecure_tls: true is exercised.
	proc, outBuf, err := startAgent(cmdArgs, cfgPath, nil, withoutCAEnv(), verbose)
	if err != nil {
		return err
	}
	defer stopAgent(proc)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, err := tlsSrv.WaitHost(ctx)
	if err != nil {
		if !verbose && outBuf.Len() > 0 {
			fmt.Fprintf(os.Stderr, "\n--- TLS Agent Output ---\n%s\n------------------------\n", outBuf.String())
		}
		fmt.Printf("[FAIL] %-36s %v\n", "Transport.TLS+InsecureTLS", err)
		return fmt.Errorf("TLS + insecure_tls check failed: %w", err)
	}
	_, violations, _ := tlsSrv.AuthReport()
	if len(violations) > 0 {
		fmt.Printf("[FAIL] %-36s %v\n", "Transport.TLS+InsecureTLS", violations)
		return fmt.Errorf("TLS auth violations: %v", violations)
	}
	fmt.Printf("[PASS] %-36s connected over TLS (insecure_tls=true, version=%s)\n", "Transport.TLS+InsecureTLS", host.GetVersion())
	return nil
}

func runStealthSuite(cmdArgs []string, workDir string, trustedCA *server.CertBundle, verbose bool) error {
	// Start local RFC 8484 HTTPS DoH server resolving real.panel.test -> 127.0.0.1
	dohSrv := server.StartMockDoHServer(trustedCA, map[string][]net.IP{
		stealthRealHost: {net.ParseIP("127.0.0.1")},
	})
	defer dohSrv.Close()

	// Issue trusted leaf certs for real.panel.test & wrong.panel.test, plus an untrusted CA cert for real.panel.test
	realCert, _, _, err := trustedCA.SignLeaf(100, []string{stealthRealHost}, nil)
	if err != nil {
		return fmt.Errorf("sign real.panel.test leaf: %w", err)
	}
	wrongCert, _, _, err := trustedCA.SignLeaf(101, []string{stealthWrongHost}, nil)
	if err != nil {
		return fmt.Errorf("sign wrong.panel.test leaf: %w", err)
	}
	untrustedCA, err := server.GenerateNamedCertBundle(workDir, "Untrusted Rogue CA", "untrusted-ca.pem", []string{stealthRealHost}, nil)
	if err != nil {
		return fmt.Errorf("generate untrusted ca: %w", err)
	}

	envWithCA := withTestCAEnv(trustedCA.CAPath)

	writeStealthConfig := func(name string, port int) (string, error) {
		p := filepath.Join(workDir, name)
		cfg := fmt.Sprintf(`server: "%s:%d"
client_secret: "%s"
uuid: "%s"
tls: true
insecure_tls: false
report_delay: 1
ip_report_period: 30
disable_auto_update: true
`, stealthRealHost, port, testSecret, testUUID)
		return p, os.WriteFile(p, []byte(cfg), 0o600)
	}

	startStealthServer := func(cert *tls.Certificate, requireSNI string) (*server.InteropServer, *server.ClientHelloSniffListener, error) {
		sniffer, err := server.NewClientHelloSniffListener(requireSNI)
		if err != nil {
			return nil, nil, err
		}
		srv, err := server.NewInteropServer(server.ServerConfig{
			ExpectedSecret:    testSecret,
			ExpectedUUID:      testUUID,
			DashboardBootTime: 1700000789,
			GeoIPCountryCode:  "US",
			TLSCert:           cert,
			Listener:          sniffer,
		})
		if err != nil {
			_ = sniffer.Close()
			return nil, nil, err
		}
		return srv, sniffer, nil
	}

	passed := 0
	total := 7
	var failures []string

	runCase := func(name string, fn func() (string, error)) {
		detail, err := fn()
		if err != nil {
			fmt.Printf("[FAIL] %-36s %v\n", name, err)
			failures = append(failures, fmt.Sprintf("%s: %v", name, err))
		} else {
			passed++
			fmt.Printf("[PASS] %-36s %s\n", name, detail)
		}
	}

	// Stealth 1: Default hide_sni=true + RFC 8484 DoH (--no-doh-fallback)
	runCase("Stealth.DefaultHideSNI+DoH", func() (string, error) {
		dohSrv.ResetQueries()
		srv, sniffer, err := startStealthServer(&realCert, "")
		if err != nil {
			return "", err
		}
		defer srv.Stop()

		cfgPath, err := writeStealthConfig("stealth-default.yml", srv.Port())
		if err != nil {
			return "", err
		}
		extra := []string{"--doh-server", dohSrv.URL(), "--no-doh-fallback"}
		proc, outBuf, err := startAgent(cmdArgs, cfgPath, extra, envWithCA, verbose)
		if err != nil {
			return "", err
		}
		defer stopAgent(proc)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := srv.WaitHost(ctx); err != nil {
			dumpIfNotVerbose(verbose, nameOf("Stealth.DefaultHideSNI+DoH"), outBuf)
			return "", err
		}
		if _, err := srv.WaitStates(ctx, 1); err != nil {
			dumpIfNotVerbose(verbose, nameOf("Stealth.DefaultHideSNI+DoH"), outBuf)
			return "", err
		}

		queries, postHits := dohSrv.Queries()
		if postHits < 1 {
			return "", fmt.Errorf("mock DoH server received %d POST /dns-query calls, want >= 1", postHits)
		}
		sawDomain := false
		for _, q := range queries {
			if q.Name == stealthRealHost && q.Method == "POST" {
				sawDomain = true
				break
			}
		}
		if !sawDomain {
			return "", fmt.Errorf("mock DoH server did not receive POST query for %q: %+v", stealthRealHost, queries)
		}

		obs := sniffer.Observations()
		if len(obs) == 0 {
			return "", errors.New("no TLS ClientHello observed by sniffer")
		}
		for i, o := range obs {
			if o.HasSNI {
				return "", fmt.Errorf("ClientHello[%d] leaked SNI extension 0x0000 (sni=%q) when hide_sni=true default", i, o.SNI)
			}
		}

		wantAuth := fmt.Sprintf("%s:%d", stealthRealHost, srv.Port())
		auths := srv.Authorities("ReportSystemInfo2")
		if len(auths) == 0 || auths[0] != wantAuth {
			return "", fmt.Errorf("ReportSystemInfo2 :authority = %v, want %q", auths, wantAuth)
		}
		if _, violations, _ := srv.AuthReport(); len(violations) > 0 {
			return "", fmt.Errorf("auth violations: %v", violations)
		}
		return fmt.Sprintf("doh_posts=%d has_sni=false :authority=%s state=ok", postHits, wantAuth), nil
	})

	// Stealth 2: Decoy SNI (--sni decoy.front.test) while verifying real.panel.test cert & :authority
	runCase("Stealth.DecoySNI", func() (string, error) {
		srv, sniffer, err := startStealthServer(&realCert, "")
		if err != nil {
			return "", err
		}
		defer srv.Stop()

		cfgPath, err := writeStealthConfig("stealth-decoy.yml", srv.Port())
		if err != nil {
			return "", err
		}
		extra := []string{"--doh-server", dohSrv.URL(), "--no-doh-fallback", "--sni", stealthDecoyHost}
		proc, outBuf, err := startAgent(cmdArgs, cfgPath, extra, envWithCA, verbose)
		if err != nil {
			return "", err
		}
		defer stopAgent(proc)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := srv.WaitHost(ctx); err != nil {
			dumpIfNotVerbose(verbose, "Stealth.DecoySNI", outBuf)
			return "", err
		}

		obs := sniffer.Observations()
		if len(obs) == 0 || !obs[0].HasSNI || obs[0].SNI != stealthDecoyHost {
			return "", fmt.Errorf("ClientHello observations = %+v, want HasSNI=true SNI=%q", obs, stealthDecoyHost)
		}
		wantAuth := fmt.Sprintf("%s:%d", stealthRealHost, srv.Port())
		auths := srv.Authorities("ReportSystemInfo2")
		if len(auths) == 0 || auths[0] != wantAuth {
			return "", fmt.Errorf("ReportSystemInfo2 :authority = %v, want %q", auths, wantAuth)
		}
		return fmt.Sprintf("sni=%q :authority=%s real-cert-verified=ok", obs[0].SNI, wantAuth), nil
	})

	// Stealth 3: Real SNI opt-out (--no-hide-sni)
	runCase("Stealth.NoHideSNI", func() (string, error) {
		srv, sniffer, err := startStealthServer(&realCert, "")
		if err != nil {
			return "", err
		}
		defer srv.Stop()

		cfgPath, err := writeStealthConfig("stealth-nohide.yml", srv.Port())
		if err != nil {
			return "", err
		}
		extra := []string{"--doh-server", dohSrv.URL(), "--no-doh-fallback", "--no-hide-sni"}
		proc, outBuf, err := startAgent(cmdArgs, cfgPath, extra, envWithCA, verbose)
		if err != nil {
			return "", err
		}
		defer stopAgent(proc)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := srv.WaitHost(ctx); err != nil {
			dumpIfNotVerbose(verbose, "Stealth.NoHideSNI", outBuf)
			return "", err
		}

		obs := sniffer.Observations()
		if len(obs) == 0 || !obs[0].HasSNI || obs[0].SNI != stealthRealHost {
			return "", fmt.Errorf("ClientHello observations = %+v, want HasSNI=true SNI=%q", obs, stealthRealHost)
		}
		return fmt.Sprintf("sni=%q", obs[0].SNI), nil
	})

	// Stealth 4: Untrusted CA MUST be rejected when hide_sni=true, insecure_tls=false
	runCase("Stealth.RejectUntrustedCA", func() (string, error) {
		srv, sniffer, err := startStealthServer(&untrustedCA.TLSCert, "")
		if err != nil {
			return "", err
		}
		defer srv.Stop()

		cfgPath, err := writeStealthConfig("stealth-untrusted.yml", srv.Port())
		if err != nil {
			return "", err
		}
		extra := []string{"--doh-server", dohSrv.URL(), "--no-doh-fallback"}
		proc, outBuf, err := startAgent(cmdArgs, cfgPath, extra, envWithCA, verbose)
		if err != nil {
			return "", err
		}
		defer stopAgent(proc)

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		obs, err := sniffer.WaitObservations(ctx, 1)
		if err != nil {
			dumpIfNotVerbose(verbose, "Stealth.RejectUntrustedCA", outBuf)
			return "", fmt.Errorf("agent never dialed TLS server: %w", err)
		}
		if obs[0].HasSNI {
			return "", fmt.Errorf("unexpected SNI %q leaked on untrusted CA dial", obs[0].SNI)
		}
		time.Sleep(1500 * time.Millisecond)
		if srv.HostCount() > 0 {
			return "", errors.New("agent completed ReportSystemInfo2 against an untrusted CA!")
		}
		return "has_sni=false untrusted-ca=rejected (0 RPCs)", nil
	})

	// Stealth 5: Wrong-hostname cert (trusted CA, SAN=wrong.panel.test) MUST be rejected
	runCase("Stealth.RejectWrongHostname", func() (string, error) {
		srv, sniffer, err := startStealthServer(&wrongCert, "")
		if err != nil {
			return "", err
		}
		defer srv.Stop()

		cfgPath, err := writeStealthConfig("stealth-wronghost.yml", srv.Port())
		if err != nil {
			return "", err
		}
		extra := []string{"--doh-server", dohSrv.URL(), "--no-doh-fallback"}
		proc, outBuf, err := startAgent(cmdArgs, cfgPath, extra, envWithCA, verbose)
		if err != nil {
			return "", err
		}
		defer stopAgent(proc)

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		obs, err := sniffer.WaitObservations(ctx, 1)
		if err != nil {
			dumpIfNotVerbose(verbose, "Stealth.RejectWrongHostname", outBuf)
			return "", fmt.Errorf("agent never dialed TLS server: %w", err)
		}
		if obs[0].HasSNI {
			return "", fmt.Errorf("unexpected SNI %q leaked on wrong-hostname dial", obs[0].SNI)
		}
		time.Sleep(1500 * time.Millisecond)
		if srv.HostCount() > 0 {
			return "", errors.New("agent accepted cert for wrong.panel.test while dialing real.panel.test!")
		}
		return "has_sni=false wrong-san=rejected (0 RPCs)", nil
	})

	// Stealth 6: SNI-enforcing server with default sni_fallback=false MUST fail closed (never leak SNI)
	runCase("Stealth.SNIFallback.FailClosed", func() (string, error) {
		srv, sniffer, err := startStealthServer(&realCert, stealthRealHost)
		if err != nil {
			return "", err
		}
		defer srv.Stop()

		cfgPath, err := writeStealthConfig("stealth-failclosed.yml", srv.Port())
		if err != nil {
			return "", err
		}
		extra := []string{"--doh-server", dohSrv.URL(), "--no-doh-fallback"}
		proc, outBuf, err := startAgent(cmdArgs, cfgPath, extra, envWithCA, verbose)
		if err != nil {
			return "", err
		}
		defer stopAgent(proc)

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if _, err := sniffer.WaitObservations(ctx, 1); err != nil {
			dumpIfNotVerbose(verbose, "Stealth.SNIFallback.FailClosed", outBuf)
			return "", fmt.Errorf("agent never attempted SNI-less dial: %w", err)
		}
		time.Sleep(1500 * time.Millisecond)
		obs := sniffer.Observations()
		for i, o := range obs {
			if o.HasSNI {
				return "", fmt.Errorf("sni_fallback=false leaked SNI on attempt[%d]: sni=%q", i, o.SNI)
			}
		}
		if srv.HostCount() > 0 {
			return "", errors.New("unexpected RPC success despite unrecognized_name alert")
		}
		return fmt.Sprintf("attempts=%d leaked_sni=false fail-closed=ok", len(obs)), nil
	})

	// Stealth 7: SNI-enforcing server with explicit --sni-fallback MUST retry with real SNI & succeed
	runCase("Stealth.SNIFallback.OptIn", func() (string, error) {
		srv, sniffer, err := startStealthServer(&realCert, stealthRealHost)
		if err != nil {
			return "", err
		}
		defer srv.Stop()

		cfgPath, err := writeStealthConfig("stealth-fallback.yml", srv.Port())
		if err != nil {
			return "", err
		}
		extra := []string{"--doh-server", dohSrv.URL(), "--no-doh-fallback", "--sni-fallback"}
		proc, outBuf, err := startAgent(cmdArgs, cfgPath, extra, envWithCA, verbose)
		if err != nil {
			return "", err
		}
		defer stopAgent(proc)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := srv.WaitHost(ctx); err != nil {
			dumpIfNotVerbose(verbose, "Stealth.SNIFallback.OptIn", outBuf)
			return "", err
		}
		obs := sniffer.Observations()
		if len(obs) < 2 {
			return "", fmt.Errorf("expected >=2 ClientHello attempts (no-SNI rejected then real-SNI retry), got %+v", obs)
		}
		if obs[0].HasSNI || !obs[0].Rejected {
			return "", fmt.Errorf("attempt[0] = %+v, want HasSNI=false Rejected=true", obs[0])
		}
		sawRealRetry := false
		for _, o := range obs[1:] {
			if o.HasSNI && o.SNI == stealthRealHost && !o.Rejected {
				sawRealRetry = true
				break
			}
		}
		if !sawRealRetry {
			return "", fmt.Errorf("never observed accepted retry with SNI=%q: %+v", stealthRealHost, obs)
		}
		return fmt.Sprintf("attempt1=no-sni(rejected) -> retry=sni(%s) rpc=ok", stealthRealHost), nil
	})

	fmt.Printf("Summary: %d/%d stealth checks passed\n", passed, total)
	if len(failures) > 0 {
		return fmt.Errorf("%d/%d stealth checks failed:\n  - %s", len(failures), total, strings.Join(failures, "\n  - "))
	}
	return nil
}

func nameOf(s string) string { return s }

func dumpIfNotVerbose(verbose bool, label string, buf *bytes.Buffer) {
	if !verbose && buf != nil && buf.Len() > 0 {
		fmt.Fprintf(os.Stderr, "\n--- %s Agent Output ---\n%s\n------------------------\n", label, buf.String())
	}
}

func withoutCAEnv() []string {
	var clean []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SSL_CERT_FILE=") ||
			strings.HasPrefix(kv, "REQUESTS_CA_BUNDLE=") ||
			strings.HasPrefix(kv, "NODE_EXTRA_CA_CERTS=") ||
			strings.HasPrefix(kv, "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=") {
			continue
		}
		clean = append(clean, kv)
	}
	return clean
}

func withTestCAEnv(caPath string) []string {
	return append(withoutCAEnv(),
		"SSL_CERT_FILE="+caPath,
		"REQUESTS_CA_BUNDLE="+caPath,
		"NODE_EXTRA_CA_CERTS="+caPath,
	)
}

func startAgent(baseArgs []string, cfgPath string, extraFlags []string, env []string, verbose bool) (*exec.Cmd, *bytes.Buffer, error) {
	args := append(append([]string(nil), baseArgs[1:]...), "-c", cfgPath)
	args = append(args, extraFlags...)
	cmd := exec.Command(baseArgs[0], args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var outBuf bytes.Buffer
	if verbose {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	} else {
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
	}
	if err := cmd.Start(); err != nil {
		return nil, &outBuf, fmt.Errorf("start agent %v: %w", baseArgs, err)
	}
	return cmd, &outBuf, nil
}

func stopAgent(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Graceful SIGTERM to process group first
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
	}
}

func resolveAgentCommand(target, explicit, root string) ([]string, error) {
	if explicit != "" {
		fields := strings.Fields(explicit)
		if len(fields) == 0 {
			return nil, fmt.Errorf("empty --agent-cmd")
		}
		return fields, nil
	}
	switch target {
	case "python":
		candidates := []string{
			filepath.Join(root, "python", ".venv", "bin", "python"),
			filepath.Join(root, "python", ".venv", "bin", "python3"),
		}
		for _, py := range candidates {
			if st, err := os.Stat(py); err == nil && !st.IsDir() {
				return []string{py, "-m", "nz_sdk"}, nil
			}
		}
		if py, err := exec.LookPath("python3"); err == nil {
			return []string{py, "-m", "nz_sdk"}, nil
		}
		return nil, fmt.Errorf("could not find python3 or python/.venv/bin/python under %s", root)
	case "node":
		nodeBin, err := exec.LookPath("node")
		if err != nil {
			return nil, fmt.Errorf("node not found in PATH: %w", err)
		}
		candidates := []string{
			filepath.Join(root, "node", "dist", "cli.cjs"),
			filepath.Join(root, "node", "dist", "cli.js"),
			filepath.Join(root, "node", "dist", "cli.mjs"),
		}
		for _, cli := range candidates {
			if st, err := os.Stat(cli); err == nil && !st.IsDir() {
				return []string{nodeBin, cli}, nil
			}
		}
		return nil, fmt.Errorf("could not find built node CLI (dist/cli.js or dist/cli.cjs) under %s/node", root)
	default:
		return nil, fmt.Errorf("unsupported --target %q (expected python or node)", target)
	}
}

func detectRepoRoot(start string) string {
	dir := start
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, "proto", "nezha.proto")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return start
}

func labelOf(target, cmd string) string {
	if target != "" {
		return target
	}
	return cmd
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "INTEROP ERROR: %v\n", err)
	os.Exit(1)
}

package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kaecho/nz-sdk/tests/interop/server"
)

const (
	testSecret = "InteropTestSecret1234567890"
	testUUID   = "11111111-2222-4333-8444-555555555555"
)

func main() {
	var (
		target   = flag.String("target", "", "Target SDK to verify: python | node | custom")
		agentCmd = flag.String("agent-cmd", "", "Explicit command to launch agent (receives -c <config.yml>)")
		repoRoot = flag.String("repo-root", "", "Path to nz-sdk repository root (auto-detected if empty)")
		timeout  = flag.Duration("timeout", 90*time.Second, "Overall interop suite timeout")
		skipTLS  = flag.Bool("skip-tls-check", false, "Skip the secondary TLS + insecure_tls handshake check")
		verbose  = flag.Bool("verbose", false, "Stream agent stdout/stderr live")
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

	// Phase 1: Full plaintext gRPC + local HTTPS probe + all tasks & IOStream sub-protocols
	if err := runMainSuite(cmdArgs, workDir, certBundle, *timeout, *verbose); err != nil {
		fatal(err)
	}

	// Phase 2: TLS + insecure_tls handshake verification against self-signed TLS gRPC server
	if !*skipTLS {
		if err := runTLSCheck(cmdArgs, workDir, certBundle, *verbose); err != nil {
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

	env := append(os.Environ(),
		"SSL_CERT_FILE="+certBundle.CAPath,
		"REQUESTS_CA_BUNDLE="+certBundle.CAPath,
		"NODE_EXTRA_CA_CERTS="+certBundle.CAPath,
	)

	proc, outBuf, err := startAgent(cmdArgs, cfgPath, env, verbose)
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
	fmt.Printf("Summary: %d/%d checks passed\n", passed, len(results))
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

	// Intentionally DO NOT set SSL_CERT_FILE / GRPC_DEFAULT_SSL_ROOTS_FILE_PATH
	// so the agent MUST actually honor insecure_tls: true against the self-signed cert.
	var cleanEnv []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SSL_CERT_FILE=") ||
			strings.HasPrefix(kv, "NODE_EXTRA_CA_CERTS=") ||
			strings.HasPrefix(kv, "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=") {
			continue
		}
		cleanEnv = append(cleanEnv, kv)
	}

	proc, outBuf, err := startAgent(cmdArgs, cfgPath, cleanEnv, verbose)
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

func startAgent(baseArgs []string, cfgPath string, env []string, verbose bool) (*exec.Cmd, *bytes.Buffer, error) {
	args := append(append([]string(nil), baseArgs[1:]...), "-c", cfgPath)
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

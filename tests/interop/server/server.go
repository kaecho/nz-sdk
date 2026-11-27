package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"

	pb "github.com/kaecho/nz-sdk/tests/interop/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	protoimpl "google.golang.org/protobuf/proto"
)

var (
	rfc4122UUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	ioStreamMagic      = []byte{0xff, 0x05, 0xff, 0x05}
)

// IOStreamHandler handles an attached IOStream after the server has validated
// the 4 auth headers and verified the exact FF 05 FF 05 || stream_id handshake.
type IOStreamHandler func(stream pb.NezhaService_IOStreamServer, streamID string) error

// ServerConfig configures the Go wire-compatibility NezhaService server.
type ServerConfig struct {
	ExpectedSecret    string
	ExpectedUUID      string
	DashboardBootTime uint64
	GeoIPCountryCode  string
	TLSBundle         *CertBundle      // if non-nil (and TLSConfig/TLSCert nil), serve gRPC over TLS using TLSBundle.TLSCert
	TLSCert           *tls.Certificate // explicit TLS leaf cert override (e.g., for stealth domain/wrong-host tests)
	TLSConfig         *tls.Config      // full custom TLS config override (e.g., Go 1.24+/1.27 native TLS 1.3 ECH server)
	Listener          net.Listener     // optional custom listener (e.g., ClientHello sniffer listener)
}

// InteropServer implements /proto.NezhaService/* matching real nezhahq/nezha
// wire protocol and authentication rules.
type InteropServer struct {
	pb.UnimplementedNezhaServiceServer

	cfg      ServerConfig
	grpcSrv  *grpc.Server
	listener net.Listener

	mu               sync.Mutex
	authCounts       map[string]int
	authorities      map[string][]string
	tlsStates        map[string][]tls.ConnectionState
	authViolations   []string
	hosts            []*pb.Host
	states           []*pb.State
	geoIPs           []*pb.GeoIP
	taskResults      []*pb.TaskResult
	unexpectedResult []uint64
	noResultTaskIDs  map[uint64]bool
	taskWaiters      map[uint64]chan *pb.TaskResult
	ioHandlers       map[string]IOStreamHandler
	ioErrors         map[string]chan error

	taskStream    pb.NezhaService_RequestTaskServer
	taskSendMu    sync.Mutex
	taskReadyCh   chan struct{}
	taskReadyOnce sync.Once
	hostNotifyCh  chan struct{}
	stateNotifyCh chan struct{}
	geoipNotifyCh chan struct{}
}

// NewInteropServer creates and starts a listening Go gRPC NezhaService server.
func NewInteropServer(cfg ServerConfig) (*InteropServer, error) {
	if cfg.DashboardBootTime == 0 {
		cfg.DashboardBootTime = 1700000123
	}
	if cfg.GeoIPCountryCode == "" {
		cfg.GeoIPCountryCode = "US"
	}

	lis := cfg.Listener
	if lis == nil {
		var err error
		lis, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("listen tcp: %w", err)
		}
	}

	var opts []grpc.ServerOption
	if cfg.TLSConfig != nil {
		creds := credentials.NewTLS(cfg.TLSConfig)
		opts = append(opts, grpc.Creds(creds))
	} else if cfg.TLSCert != nil {
		creds := credentials.NewServerTLSFromCert(cfg.TLSCert)
		opts = append(opts, grpc.Creds(creds))
	} else if cfg.TLSBundle != nil {
		creds := credentials.NewServerTLSFromCert(&cfg.TLSBundle.TLSCert)
		opts = append(opts, grpc.Creds(creds))
	}

	s := &InteropServer{
		cfg:             cfg,
		grpcSrv:         grpc.NewServer(opts...),
		listener:        lis,
		authCounts:      make(map[string]int),
		authorities:     make(map[string][]string),
		tlsStates:       make(map[string][]tls.ConnectionState),
		noResultTaskIDs: make(map[uint64]bool),
		taskWaiters:     make(map[uint64]chan *pb.TaskResult),
		ioHandlers:      make(map[string]IOStreamHandler),
		ioErrors:        make(map[string]chan error),
		taskReadyCh:     make(chan struct{}),
		hostNotifyCh:    make(chan struct{}, 32),
		stateNotifyCh:   make(chan struct{}, 128),
		geoipNotifyCh:   make(chan struct{}, 32),
	}
	pb.RegisterNezhaServiceServer(s.grpcSrv, s)

	go func() {
		_ = s.grpcSrv.Serve(lis)
	}()

	return s, nil
}

// Addr returns the host:port address of the gRPC server.
func (s *InteropServer) Addr() string {
	return s.listener.Addr().String()
}

// Port returns the TCP port of the gRPC server.
func (s *InteropServer) Port() int {
	if tcpAddr, ok := s.listener.Addr().(*net.TCPAddr); ok {
		return tcpAddr.Port
	}
	_, portStr, err := net.SplitHostPort(s.listener.Addr().String())
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(portStr)
	return p
}

// Stop stops the gRPC server cleanly.
func (s *InteropServer) Stop() {
	s.grpcSrv.Stop()
	_ = s.listener.Close()
}

func (s *InteropServer) recordViolation(msg string) {
	s.mu.Lock()
	s.authViolations = append(s.authViolations, msg)
	s.mu.Unlock()
}

// checkAuth enforces ALL 4 metadata headers required by docs/SPEC.md §2.3
// and RFC 4122 UUID syntax matching nezhahq/nezha/service/rpc/auth.go.
func (s *InteropServer) checkAuth(ctx context.Context, rpcName string) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		msg := fmt.Sprintf("%s: missing incoming gRPC metadata", rpcName)
		s.recordViolation(msg)
		return status.Error(codes.Unauthenticated, msg)
	}

	required := []struct {
		key  string
		want string
	}{
		{"client-secret", s.cfg.ExpectedSecret},
		{"client_secret", s.cfg.ExpectedSecret},
		{"client-uuid", s.cfg.ExpectedUUID},
		{"client_uuid", s.cfg.ExpectedUUID},
	}

	for _, r := range required {
		vals := md.Get(r.key)
		if len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
			msg := fmt.Sprintf("%s: missing required auth metadata header %q", rpcName, r.key)
			s.recordViolation(msg)
			return status.Error(codes.Unauthenticated, msg)
		}
		got := strings.TrimSpace(vals[0])
		if got != r.want {
			msg := fmt.Sprintf("%s: metadata %q = %q, want %q", rpcName, r.key, got, r.want)
			s.recordViolation(msg)
			return status.Error(codes.Unauthenticated, msg)
		}
	}

	uuidVal := strings.TrimSpace(md.Get("client-uuid")[0])
	if !rfc4122UUIDPattern.MatchString(uuidVal) {
		msg := fmt.Sprintf("%s: invalid RFC 4122 UUID %q", rpcName, uuidVal)
		s.recordViolation(msg)
		return status.Error(codes.Unauthenticated, msg)
	}

	authVals := md.Get(":authority")
	authHeader := ""
	if len(authVals) > 0 {
		authHeader = strings.TrimSpace(authVals[0])
	}

	var tlsState *tls.ConnectionState
	if p, ok := peer.FromContext(ctx); ok && p != nil {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			st := ti.State
			tlsState = &st
		}
	}

	s.mu.Lock()
	s.authCounts[rpcName]++
	if authHeader != "" {
		s.authorities[rpcName] = append(s.authorities[rpcName], authHeader)
	}
	if tlsState != nil {
		s.tlsStates[rpcName] = append(s.tlsStates[rpcName], *tlsState)
	}
	s.mu.Unlock()
	return nil
}

// Authorities returns all observed HTTP/2 `:authority` values for the given RPC.
func (s *InteropServer) Authorities(rpcName string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.authorities[rpcName]...)
}

// TLSStates returns all observed tls.ConnectionState snapshots for the given RPC.
func (s *InteropServer) TLSStates(rpcName string) []tls.ConnectionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tls.ConnectionState(nil), s.tlsStates[rpcName]...)
}

// HostCount returns the number of ReportSystemInfo2 calls received.
func (s *InteropServer) HostCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hosts)
}

func (s *InteropServer) ReportSystemInfo2(ctx context.Context, host *pb.Host) (*pb.Uint64Receipt, error) {
	if err := s.checkAuth(ctx, "ReportSystemInfo2"); err != nil {
		return nil, err
	}
	cloned := protoimpl.Clone(host).(*pb.Host)
	s.mu.Lock()
	s.hosts = append(s.hosts, cloned)
	s.mu.Unlock()
	select {
	case s.hostNotifyCh <- struct{}{}:
	default:
	}
	return &pb.Uint64Receipt{Data: s.cfg.DashboardBootTime}, nil
}

func (s *InteropServer) ReportSystemInfo(ctx context.Context, host *pb.Host) (*pb.Receipt, error) {
	if err := s.checkAuth(ctx, "ReportSystemInfo"); err != nil {
		return nil, err
	}
	return &pb.Receipt{Proced: true}, nil
}

func (s *InteropServer) ReportSystemState(stream pb.NezhaService_ReportSystemStateServer) error {
	if err := s.checkAuth(stream.Context(), "ReportSystemState"); err != nil {
		return err
	}
	for {
		st, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		cloned := protoimpl.Clone(st).(*pb.State)
		s.mu.Lock()
		s.states = append(s.states, cloned)
		s.mu.Unlock()
		select {
		case s.stateNotifyCh <- struct{}{}:
		default:
		}
		if err := stream.Send(&pb.Receipt{Proced: true}); err != nil {
			return err
		}
	}
}

func (s *InteropServer) ReportGeoIP(ctx context.Context, report *pb.GeoIP) (*pb.GeoIP, error) {
	if err := s.checkAuth(ctx, "ReportGeoIP"); err != nil {
		return nil, err
	}
	// Mirror nezhahq/nezha/service/rpc/geoip_rpc.go strict IP validation.
	if ipMsg := report.GetIp(); ipMsg != nil {
		if v4 := ipMsg.GetIpv4(); v4 != "" {
			addr, err := netip.ParseAddr(v4)
			if err != nil || addr.Zone() != "" || !addr.Is4() || addr.Is4In6() {
				return nil, status.Errorf(codes.InvalidArgument, "invalid ipv4: %q", v4)
			}
		}
		if v6 := ipMsg.GetIpv6(); v6 != "" {
			addr, err := netip.ParseAddr(v6)
			if err != nil || addr.Zone() != "" || !addr.Is6() || addr.Is4In6() {
				return nil, status.Errorf(codes.InvalidArgument, "invalid ipv6: %q", v6)
			}
		}
	}

	cloned := protoimpl.Clone(report).(*pb.GeoIP)
	s.mu.Lock()
	s.geoIPs = append(s.geoIPs, cloned)
	s.mu.Unlock()
	select {
	case s.geoipNotifyCh <- struct{}{}:
	default:
	}

	return &pb.GeoIP{
		Ip:                nil,
		CountryCode:       s.cfg.GeoIPCountryCode,
		DashboardBootTime: s.cfg.DashboardBootTime,
	}, nil
}

func (s *InteropServer) RequestTask(stream pb.NezhaService_RequestTaskServer) error {
	if err := s.checkAuth(stream.Context(), "RequestTask"); err != nil {
		return err
	}

	s.mu.Lock()
	s.taskStream = stream
	s.mu.Unlock()
	s.taskReadyOnce.Do(func() { close(s.taskReadyCh) })

	defer func() {
		s.mu.Lock()
		if s.taskStream == stream {
			s.taskStream = nil
		}
		s.mu.Unlock()
	}()

	for {
		res, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		cloned := protoimpl.Clone(res).(*pb.TaskResult)
		s.mu.Lock()
		s.taskResults = append(s.taskResults, cloned)
		if s.noResultTaskIDs[cloned.GetId()] {
			s.unexpectedResult = append(s.unexpectedResult, cloned.GetId())
		}
		waiter, ok := s.taskWaiters[cloned.GetId()]
		if ok {
			delete(s.taskWaiters, cloned.GetId())
		}
		s.mu.Unlock()
		if ok {
			waiter <- cloned
		}
	}
}

func (s *InteropServer) IOStream(stream pb.NezhaService_IOStreamServer) error {
	if err := s.checkAuth(stream.Context(), "IOStream"); err != nil {
		return err
	}

	first, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("iostream recv attach frame: %w", err)
	}
	raw := first.GetData()
	if len(raw) < 4 || !bytes.Equal(raw[:4], ioStreamMagic) {
		msg := fmt.Sprintf("IOStream attach frame missing FF 05 FF 05 magic: got %x", raw)
		s.recordViolation(msg)
		return status.Error(codes.InvalidArgument, msg)
	}
	streamID := string(raw[4:])
	if streamID == "" {
		msg := "IOStream attach frame has empty stream_id"
		s.recordViolation(msg)
		return status.Error(codes.InvalidArgument, msg)
	}

	s.mu.Lock()
	handler, ok := s.ioHandlers[streamID]
	errCh := s.ioErrors[streamID]
	delete(s.ioHandlers, streamID)
	s.mu.Unlock()

	if !ok {
		return status.Errorf(codes.NotFound, "unexpected IOStream stream_id %q", streamID)
	}

	herr := handler(stream, streamID)
	if errCh != nil {
		errCh <- herr
	}
	return nil
}

// RegisterIOStream registers an expected IOStream handler before dispatching the task.
func (s *InteropServer) RegisterIOStream(streamID string, handler IOStreamHandler) <-chan error {
	errCh := make(chan error, 1)
	s.mu.Lock()
	s.ioHandlers[streamID] = handler
	s.ioErrors[streamID] = errCh
	s.mu.Unlock()
	return errCh
}

// WaitTaskStreamReady blocks until the agent opens the RequestTask stream.
func (s *InteropServer) WaitTaskStreamReady(ctx context.Context) error {
	select {
	case <-s.taskReadyCh:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("timed out waiting for RequestTask stream: %w", ctx.Err())
	}
}

// SendTaskAndWait dispatches a Task on RequestTask and awaits the matching TaskResult.
func (s *InteropServer) SendTaskAndWait(ctx context.Context, task *pb.Task) (*pb.TaskResult, error) {
	waiter := make(chan *pb.TaskResult, 1)
	s.mu.Lock()
	stream := s.taskStream
	if stream == nil {
		s.mu.Unlock()
		return nil, errors.New("RequestTask stream is not connected")
	}
	s.taskWaiters[task.GetId()] = waiter
	s.mu.Unlock()

	s.taskSendMu.Lock()
	err := stream.Send(task)
	s.taskSendMu.Unlock()
	if err != nil {
		s.mu.Lock()
		delete(s.taskWaiters, task.GetId())
		s.mu.Unlock()
		return nil, fmt.Errorf("send task %d (type %d): %w", task.GetId(), task.GetType(), err)
	}

	select {
	case res := <-waiter:
		return res, nil
	case <-ctx.Done():
		s.mu.Lock()
		delete(s.taskWaiters, task.GetId())
		s.mu.Unlock()
		return nil, fmt.Errorf("timed out waiting for TaskResult id=%d type=%d: %w", task.GetId(), task.GetType(), ctx.Err())
	}
}

// SendTaskNoResult dispatches an IOStream task that must NOT return a TaskResult.
func (s *InteropServer) SendTaskNoResult(task *pb.Task) error {
	s.mu.Lock()
	stream := s.taskStream
	if stream == nil {
		s.mu.Unlock()
		return errors.New("RequestTask stream is not connected")
	}
	s.noResultTaskIDs[task.GetId()] = true
	s.mu.Unlock()

	s.taskSendMu.Lock()
	err := stream.Send(task)
	s.taskSendMu.Unlock()
	return err
}

// WaitHost waits until at least one Host message has been reported.
func (s *InteropServer) WaitHost(ctx context.Context) (*pb.Host, error) {
	for {
		s.mu.Lock()
		if len(s.hosts) > 0 {
			h := s.hosts[0]
			s.mu.Unlock()
			return h, nil
		}
		s.mu.Unlock()
		select {
		case <-s.hostNotifyCh:
		case <-ctx.Done():
			return nil, fmt.Errorf("timed out waiting for ReportSystemInfo2: %w", ctx.Err())
		}
	}
}

// WaitStates waits until at least n State messages have been received and acknowledged.
func (s *InteropServer) WaitStates(ctx context.Context, n int) ([]*pb.State, error) {
	for {
		s.mu.Lock()
		if len(s.states) >= n {
			out := append([]*pb.State(nil), s.states[:n]...)
			s.mu.Unlock()
			return out, nil
		}
		s.mu.Unlock()
		select {
		case <-s.stateNotifyCh:
		case <-ctx.Done():
			s.mu.Lock()
			got := len(s.states)
			s.mu.Unlock()
			return nil, fmt.Errorf("timed out waiting for %d State ticks (got %d): %w", n, got, ctx.Err())
		}
	}
}

// WaitGeoIP waits until at least one ReportGeoIP call has been received.
func (s *InteropServer) WaitGeoIP(ctx context.Context) (*pb.GeoIP, error) {
	for {
		s.mu.Lock()
		if len(s.geoIPs) > 0 {
			g := s.geoIPs[0]
			s.mu.Unlock()
			return g, nil
		}
		s.mu.Unlock()
		select {
		case <-s.geoipNotifyCh:
		case <-ctx.Done():
			return nil, fmt.Errorf("timed out waiting for ReportGeoIP: %w", ctx.Err())
		}
	}
}

// AuthReport returns recorded per-RPC auth counts, violations, and unexpected IOStream TaskResults.
func (s *InteropServer) AuthReport() (counts map[string]int, violations []string, unexpected []uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts = make(map[string]int, len(s.authCounts))
	for k, v := range s.authCounts {
		counts[k] = v
	}
	violations = append([]string(nil), s.authViolations...)
	unexpected = append([]uint64(nil), s.unexpectedResult...)
	return counts, violations, unexpected
}

// RecvNonEmpty reads the next non-empty IOStreamData frame, ignoring 0-byte keepalives.
func RecvNonEmpty(stream pb.NezhaService_IOStreamServer) ([]byte, error) {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil, err
		}
		data := msg.GetData()
		if len(data) == 0 {
			continue
		}
		return data, nil
	}
}

// CompareSemverAtLeast checks whether ver (e.g. "v2.4.0" or "2.4.0") is >= minMajor.minMinor.minPatch.
func CompareSemverAtLeast(ver string, minMajor, minMinor, minPatch int) (bool, error) {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false, fmt.Errorf("invalid semver %q", ver)
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return false, fmt.Errorf("invalid major in %q: %w", ver, err)
	}
	min, err := strconv.Atoi(parts[1])
	if err != nil {
		return false, fmt.Errorf("invalid minor in %q: %w", ver, err)
	}
	pat := 0
	if len(parts) >= 3 {
		pat, err = strconv.Atoi(parts[2])
		if err != nil {
			return false, fmt.Errorf("invalid patch in %q: %w", ver, err)
		}
	}
	if maj != minMajor {
		return maj > minMajor, nil
	}
	if min != minMinor {
		return min > minMinor, nil
	}
	return pat >= minPatch, nil
}

// ValidateStateFinite verifies no NaN/Inf values exist in a reported State message.
func ValidateStateFinite(st *pb.State) error {
	check := func(name string, v float64) error {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("State.%s is non-finite (%v)", name, v)
		}
		return nil
	}
	for _, item := range []struct {
		name string
		val  float64
	}{
		{"cpu", st.GetCpu()},
		{"load1", st.GetLoad1()},
		{"load5", st.GetLoad5()},
		{"load15", st.GetLoad15()},
	} {
		if err := check(item.name, item.val); err != nil {
			return err
		}
	}
	for i, g := range st.GetGpu() {
		if err := check(fmt.Sprintf("gpu[%d]", i), g); err != nil {
			return err
		}
	}
	for i, g := range st.GetGpus() {
		if err := check(fmt.Sprintf("gpus[%d].utilization", i), g.GetUtilization()); err != nil {
			return err
		}
	}
	for i, t := range st.GetTemperatures() {
		if err := check(fmt.Sprintf("temperatures[%d].temperature", i), t.GetTemperature()); err != nil {
			return err
		}
	}
	return nil
}

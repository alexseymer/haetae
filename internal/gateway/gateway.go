// Package gateway is the control plane's side of the agent connection: it
// enrolls hosts and keeps one session per connected agent.
package gateway

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/audit"
	"github.com/alexseymer/haetae/internal/deploys"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/gen/haetae/agent/v1/agentv1connect"
	"github.com/alexseymer/haetae/internal/pki"
	"github.com/alexseymer/haetae/internal/store"
	"github.com/alexseymer/haetae/internal/updates"
)

// MaxMessageBytes is the largest agent message the gateway accepts. The
// biggest legitimate message (5000 container samples) is about 0.5 MB.
const MaxMessageBytes = 4 << 20

// ErrNotConnected is returned by Send when the host has no live session.
var ErrNotConnected = errors.New("gateway: host not connected")

// Store is the persistence the gateway needs. *store.Store implements it.
type Store interface {
	EnrollHostWithExpiry(ctx context.Context, token string, info store.HostInfo, issue func(hostID uuid.UUID) (string, time.Time, error)) (store.Host, error)
	// RenewHostCert swaps in a renewed certificate; see store.RenewHostCert.
	RenewHostCert(ctx context.Context, id uuid.UUID, fromSerial, newSerial string, expires time.Time, grace time.Duration) error
	// ForgetPrevCert drops the previous certificate serial of a host.
	ForgetPrevCert(ctx context.Context, id uuid.UUID) error
	HostForAgent(ctx context.Context, id uuid.UUID) (store.Host, error)
	// MarkConnected returns the mode stored before this call; see store.MarkConnected.
	MarkConnected(ctx context.Context, id uuid.UUID, info store.HostInfo, at time.Time) (string, error)
	MarkSeen(ctx context.Context, id uuid.UUID, at time.Time) error
	MarkDisconnected(ctx context.Context, id uuid.UUID) error
	ApplyDeployEvent(ctx context.Context, orgID, hostID, deployID uuid.UUID, ev store.DeployEvent) error
	// ApplyUpdateEvent records one update phase. applied is false when the
	// run is already terminal. ErrNotFound means the run is unknown here.
	ApplyUpdateEvent(ctx context.Context, orgID, hostID, runID uuid.UUID, status, detail string) (store.UpdateRun, bool, error)
	AppendDeployLog(ctx context.Context, orgID, hostID, deployID uuid.UUID, log store.DeployLogChunk) error
	// OrgAutonomy returns the organisation's operator autonomy level.
	OrgAutonomy(ctx context.Context, orgID uuid.UUID) (string, error)
	// InsertAuditLog records host mode changes; see audit.Record.
	audit.Inserter
	ingestStore
	logStore
	securityStore
}

// Config tunes the gateway. Zero values get defaults.
type Config struct {
	// Heartbeat is the interval agents are told to use. A session with no
	// message for three intervals is closed. Default 10 s.
	Heartbeat time.Duration
	// ClientCertTTL is the lifetime of issued client certificates, at
	// enrollment and at renewal. Default one year; tests set it short.
	ClientCertTTL time.Duration
	// HelloTimeout bounds the wait for the agent's first message. Default 10 s.
	HelloTimeout time.Duration
	// SeenWriteEvery limits how often last_seen_at is written per host.
	// Default 30 s.
	SeenWriteEvery time.Duration
	// JudgeEvery limits how often an org's new log templates are judged.
	// Default 10 s.
	JudgeEvery time.Duration
	// Tap, if set, sees every message received from an agent. For tests.
	Tap func(hostID uuid.UUID, msg *agentv1.ConnectRequest)
}

func (c Config) withDefaults() Config {
	if c.Heartbeat <= 0 {
		c.Heartbeat = 10 * time.Second
	}
	// Sent to agents in whole seconds, so keep it between 1 s and 1 h.
	c.Heartbeat = min(max(c.Heartbeat, time.Second), time.Hour)
	if c.ClientCertTTL <= 0 {
		c.ClientCertTTL = 365 * 24 * time.Hour
	}
	if c.HelloTimeout <= 0 {
		c.HelloTimeout = 10 * time.Second
	}
	if c.SeenWriteEvery <= 0 {
		c.SeenWriteEvery = 30 * time.Second
	}
	if c.JudgeEvery <= 0 {
		c.JudgeEvery = 10 * time.Second
	}
	return c
}

// Gateway implements agentv1connect.AgentGatewayServiceHandler.
type Gateway struct {
	store Store
	ca    *pki.CA
	cfg   Config
	log   *slog.Logger

	mu       sync.Mutex
	sessions map[uuid.UUID]*session
	deploys  DeployService

	sbomStore  SbomStore
	matchQueue MatchQueue
	findings   updates.FindingsLookup // optional; critical-fix verification

	judgeMu sync.Mutex
	judge   judgeThrottle

	aiMu   sync.Mutex
	aiBusy map[uuid.UUID]bool
	aiSem  chan struct{}

	policyMu sync.Mutex
}

// SetFindingsLookup installs the vuln findings lookup used for image update
// critical-fix decisions. Nil is fine until the vuln worker wires it.
func (g *Gateway) SetFindingsLookup(l updates.FindingsLookup) {
	g.findings = l
}

var _ agentv1connect.AgentGatewayServiceHandler = (*Gateway)(nil)

// New returns a gateway that issues client certificates from ca.
func New(st Store, ca *pki.CA, cfg Config, log *slog.Logger) *Gateway {
	return &Gateway{
		store:    st,
		ca:       ca,
		cfg:      cfg.withDefaults(),
		log:      log,
		sessions: make(map[uuid.UUID]*session),
		judge:    judgeThrottle{every: cfg.withDefaults().JudgeEvery},
	}
}

// Handler returns the HTTP handler to mount at the returned path. It must be
// served over TLS configured with the CA's ServerTLSConfig, so verified client
// certificates reach Connect.
func (g *Gateway) Handler() (string, http.Handler) {
	path, h := agentv1connect.NewAgentGatewayServiceHandler(g,
		// Bound every message before it is decoded; the caps in ingest.go
		// only apply afterwards.
		connect.WithReadMaxBytes(MaxMessageBytes),
	)
	return path, peerIdentity(h)
}

// maxInfoLen caps host-reported strings; the agent is not trusted to be sane.
const maxInfoLen = 256

// clip cuts agent-supplied strings to maxInfoLen bytes on a rune boundary
// (PostgreSQL rejects invalid UTF-8).
func clip(s string) string {
	if len(s) <= maxInfoLen {
		return s
	}
	s = s[:maxInfoLen]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func hostInfo(h *agentv1.HostInfo) store.HostInfo {
	return store.HostInfo{
		Hostname:      clip(h.GetHostname()),
		OS:            clip(h.GetOs()),
		Kernel:        clip(h.GetKernel()),
		Arch:          clip(h.GetArch()),
		DockerVersion: clip(h.GetDockerVersion()),
		AgentVersion:  clip(h.GetAgentVersion()),
		Mode:          validMode(h.GetMode()),
	}
}

// validMode keeps a host mode the store can hold; any other value is reported
// as no mode, so a bad agent cannot break the Hello.
func validMode(m string) string {
	switch m {
	case "observe", "restart", "deploy":
		return m
	}
	return ""
}

// recordModeChange audits a Host whose reported mode differs from the one
// stored. A first report (no stored mode) and an empty report are not changes.
func (g *Gateway) recordModeChange(ctx context.Context, host store.Host, from, to string) {
	if from == "" || to == "" || from == to {
		return
	}
	if err := audit.Record(ctx, g.store, audit.Entry{
		OrgID: host.OrgID, At: time.Now(), ActorKind: audit.ActorSystem,
		Trigger: audit.TriggerAuto, ActionKind: audit.ActionHostModeChange,
		Target: host.Name, Result: "ok",
		Detail: map[string]any{"from": from, "to": to},
	}); err != nil {
		g.log.Error("audit: host mode change", "host_id", host.ID, "err", err)
	}
}

// Enroll trades a single-use token and a CSR for a client certificate.
func (g *Gateway) Enroll(ctx context.Context, req *connect.Request[agentv1.EnrollRequest]) (*connect.Response[agentv1.EnrollResponse], error) {
	msg := req.Msg
	if msg.GetToken() == "" || len(msg.GetCsrDer()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("token and csr are required"))
	}
	if csr, err := x509.ParseCertificateRequest(msg.GetCsrDer()); err != nil || csr.CheckSignature() != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("certificate signing request is malformed"))
	}

	var certDER []byte
	host, err := g.store.EnrollHostWithExpiry(ctx, msg.GetToken(), hostInfo(msg.GetHost()), func(hostID uuid.UUID) (string, time.Time, error) {
		der, serial, err := g.ca.SignClientCSR(msg.GetCsrDer(), hostID.String(), g.cfg.ClientCertTTL)
		if err != nil {
			return "", time.Time{}, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return "", time.Time{}, err
		}
		certDER = der
		return serial, cert.NotAfter, nil
	})
	switch {
	case errors.Is(err, store.ErrTokenInvalid):
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("enrollment token is invalid, expired or already used"))
	case errors.Is(err, store.ErrHostNameTaken):
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("a host with this name is already enrolled"))
	case err != nil:
		g.log.Error("enroll failed", "err", err)
		return nil, connect.NewError(connect.CodeInternal, errors.New("enrollment failed"))
	}

	g.log.Info("host enrolled", "host_id", host.ID, "name", host.Name)
	return connect.NewResponse(&agentv1.EnrollResponse{
		HostId:           host.ID.String(),
		CertificateDer:   certDER,
		CaCertificateDer: g.ca.DER,
	}), nil
}

// Connect runs one agent session until the agent leaves, goes quiet, or a
// newer session for the same host replaces it.
func (g *Gateway) Connect(ctx context.Context, stream *connect.BidiStream[agentv1.ConnectRequest, agentv1.ConnectResponse]) error {
	host, cert, err := g.authenticate(ctx)
	if err != nil {
		return err
	}
	hostID := host.ID

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	hello, err := receiveHello(ctx, stream, g.cfg.HelloTimeout)
	if err != nil {
		return err
	}
	if g.cfg.Tap != nil {
		g.cfg.Tap(host.ID, &agentv1.ConnectRequest{Msg: &agentv1.ConnectRequest_Hello{Hello: hello}})
	}

	s := newSession(hostID, cancel)
	s.orgID = host.OrgID
	s.cert = cert
	g.register(s)
	defer g.unregister(s)

	info := hostInfo(hello.GetHost())
	prevMode, err := g.store.MarkConnected(ctx, hostID, info, time.Now())
	if err != nil {
		g.log.Error("mark connected", "host_id", hostID, "err", err)
		return connect.NewError(connect.CodeUnavailable, errors.New("server busy, retry"))
	}
	g.recordModeChange(ctx, host, prevMode, info.Mode)
	g.log.Info("agent connected", "host_id", hostID)

	welcome := &agentv1.ConnectResponse{Msg: &agentv1.ConnectResponse_Welcome{Welcome: &agentv1.Welcome{
		HeartbeatSeconds: uint32(g.cfg.Heartbeat / time.Second), //nolint:gosec // G115: capped at one hour in withDefaults
		Autonomy:         g.orgAutonomy(ctx, host.OrgID),
	}}}
	if err := stream.Send(welcome); err != nil {
		return err
	}
	// Tell the agent which templates are already green for this host, so it
	// skips them from its first line.
	if ids, err := g.store.GreenTemplateIDs(ctx, host.OrgID, hostID, maxGreenIDs); err != nil {
		g.log.Warn("load green set", "host_id", hostID, "err", err)
	} else if len(ids) > 0 {
		s.setGreen(ids)
	}
	g.pushWatch(ctx, s)

	recvErr := make(chan error, 1)
	go func() { recvErr <- g.receiveLoop(ctx, stream, s) }()

	err = g.sendLoop(ctx, stream, s, recvErr)
	g.log.Info("agent disconnected", "host_id", hostID, "reason", err)
	return nil
}

// authenticate maps the verified client certificate to its host. It returns
// the host and the session certificate identity used later to authorise
// renewal.
func (g *Gateway) authenticate(ctx context.Context) (store.Host, sessionCert, error) {
	var none sessionCert
	cert, ok := ctx.Value(peerCertKey{}).(*x509.Certificate)
	if !ok {
		return store.Host{}, none, connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate required"))
	}
	raw, err := pki.HostIDFromCert(cert)
	if err != nil {
		return store.Host{}, none, connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate has no host identity"))
	}
	hostID, err := uuid.Parse(raw)
	if err != nil {
		return store.Host{}, none, connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate has an invalid host id"))
	}

	host, err := g.store.HostForAgent(ctx, hostID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Host{}, none, connect.NewError(connect.CodePermissionDenied, errors.New("unknown host"))
	}
	if err != nil {
		g.log.Error("get host", "host_id", hostID, "err", err)
		return store.Host{}, none, connect.NewError(connect.CodeUnavailable, errors.New("server busy, retry"))
	}
	if host.RevokedAt != nil {
		return store.Host{}, none, connect.NewError(connect.CodePermissionDenied, errors.New("host revoked"))
	}
	// Only the most recently issued certificate is valid for a host, plus
	// the one it replaced for a short grace period after a renewal (the
	// agent may not have received or saved the new one). The stored form of
	// the matching serial is what a renewal compares against.
	got := normalizeSerial(cert.SerialNumber.Text(16))
	sc := sessionCert{notAfter: cert.NotAfter, spki: cert.RawSubjectPublicKeyInfo}
	switch {
	case got == normalizeSerial(host.CertSerial):
		sc.serial = host.CertSerial
		if host.PrevCertSerial != "" {
			// The agent runs on the new certificate: the old one is dead.
			if err := g.store.ForgetPrevCert(ctx, hostID); err != nil {
				g.log.Warn("forget previous certificate", "host_id", hostID, "err", err)
			}
		}
	case host.PrevCertSerial != "" && got == normalizeSerial(host.PrevCertSerial) &&
		host.PrevCertValidUntil != nil && time.Now().Before(*host.PrevCertValidUntil):
		sc.serial = host.PrevCertSerial
	default:
		return store.Host{}, none, connect.NewError(connect.CodePermissionDenied, errors.New("certificate superseded"))
	}
	return host, sc, nil
}

func normalizeSerial(s string) string {
	return strings.TrimLeft(strings.ToLower(s), "0")
}

func receiveHello(ctx context.Context, stream *connect.BidiStream[agentv1.ConnectRequest, agentv1.ConnectResponse], timeout time.Duration) (*agentv1.Hello, error) {
	type result struct {
		msg *agentv1.ConnectRequest
		err error
	}
	ch := make(chan result, 1)
	go func() {
		msg, err := stream.Receive()
		ch <- result{msg, err}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		hello := r.msg.GetHello()
		if hello == nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("first message must be hello"))
		}
		return hello, nil
	case <-time.After(timeout):
		return nil, connect.NewError(connect.CodeDeadlineExceeded, errors.New("no hello received"))
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *Gateway) receiveLoop(ctx context.Context, stream *connect.BidiStream[agentv1.ConnectRequest, agentv1.ConnectResponse], s *session) error {
	lastSeenWrite := time.Now() // MarkConnected just wrote it
	for {
		msg, err := stream.Receive()
		if err != nil {
			return err
		}
		s.touch()
		if g.cfg.Tap != nil {
			g.cfg.Tap(s.hostID, msg)
		}
		switch m := msg.GetMsg().(type) {
		case *agentv1.ConnectRequest_Heartbeat:
			if time.Since(lastSeenWrite) >= g.cfg.SeenWriteEvery {
				if err := g.store.MarkSeen(ctx, s.hostID, time.Now()); err != nil {
					g.log.Warn("mark seen", "host_id", s.hostID, "err", err)
				}
				lastSeenWrite = time.Now()
			}
		case *agentv1.ConnectRequest_State:
			g.ingestState(ctx, s, m.State)
		case *agentv1.ConnectRequest_Metrics:
			g.ingestMetrics(ctx, s, m.Metrics)
		case *agentv1.ConnectRequest_Logs:
			g.ingestLogs(ctx, s, m.Logs)
		case *agentv1.ConnectRequest_Result:
			s.deliver(m.Result)
		case *agentv1.ConnectRequest_DeployEvent:
			g.handleDeployEvent(ctx, s, m.DeployEvent)
		case *agentv1.ConnectRequest_UpdateEvent:
			g.handleUpdateEvent(ctx, s, m.UpdateEvent)
		case *agentv1.ConnectRequest_DeployLog:
			g.handleDeployLog(ctx, s, m.DeployLog)
		case *agentv1.ConnectRequest_BranchUpdate:
			g.handleBranchUpdate(ctx, s, m.BranchUpdate)
		case *agentv1.ConnectRequest_SbomReport:
			g.handleSbomReport(ctx, s, m.SbomReport)
		case *agentv1.ConnectRequest_SecurityReport:
			g.handleSecurityReport(ctx, s, m.SecurityReport)
		case *agentv1.ConnectRequest_OutboundBatch:
			g.handleOutboundBatch(ctx, s, m.OutboundBatch)
		case *agentv1.ConnectRequest_ImageCandidates:
			g.handleImageCandidates(ctx, s, m.ImageCandidates)
		case *agentv1.ConnectRequest_RenewCertificate:
			g.handleRenewCertificate(ctx, s, m.RenewCertificate)
		case *agentv1.ConnectRequest_Hello:
			return connect.NewError(connect.CodeInvalidArgument, errors.New("duplicate hello"))
		default:
			// Unknown message kinds come from newer agents; ignore them.
		}
	}
}

func (g *Gateway) sendLoop(ctx context.Context, stream *connect.BidiStream[agentv1.ConnectRequest, agentv1.ConnectResponse], s *session, recvErr <-chan error) error {
	idleLimit := 3 * g.cfg.Heartbeat
	check := time.NewTicker(g.cfg.Heartbeat)
	defer check.Stop()

	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case err := <-recvErr:
			return err
		case <-check.C:
			if s.idle() > idleLimit {
				return fmt.Errorf("no message for %s", idleLimit)
			}
		case ids := <-s.green:
			msg := &agentv1.ConnectResponse{Msg: &agentv1.ConnectResponse_Green{Green: &agentv1.GreenSet{TemplateIds: ids}}}
			if err := stream.Send(msg); err != nil {
				return err
			}
		case level := <-s.policy:
			msg := &agentv1.ConnectResponse{Msg: &agentv1.ConnectResponse_Policy{Policy: &agentv1.Policy{Autonomy: level}}}
			if err := stream.Send(msg); err != nil {
				return err
			}
		case resp := <-s.renew:
			msg := &agentv1.ConnectResponse{Msg: &agentv1.ConnectResponse_RenewCertificate{RenewCertificate: resp}}
			if err := stream.Send(msg); err != nil {
				return err
			}
		case ws := <-s.watch:
			msg := &agentv1.ConnectResponse{Msg: &agentv1.ConnectResponse_Watch{Watch: ws}}
			if err := stream.Send(msg); err != nil {
				return err
			}
		case cmd := <-s.outbox:
			if err := stream.Send(&agentv1.ConnectResponse{Msg: &agentv1.ConnectResponse_Command{Command: cmd}}); err != nil {
				return err
			}
		}
	}
}

func (g *Gateway) register(s *session) {
	g.mu.Lock()
	old := g.sessions[s.hostID]
	g.sessions[s.hostID] = s
	g.mu.Unlock()
	if old != nil {
		old.cancel(errors.New("replaced by a newer session"))
	}
}

// DisconnectHost closes the live session of a host at once, if it has one.
// It reports whether a session was closed. The agent cannot come back with
// its old certificate once the host is revoked (authenticate refuses it).
func (g *Gateway) DisconnectHost(hostID uuid.UUID) bool {
	g.mu.Lock()
	s := g.sessions[hostID]
	g.mu.Unlock()
	if s == nil {
		return false
	}
	s.cancel(errors.New("host removed"))
	return true
}

func (g *Gateway) unregister(s *session) {
	g.mu.Lock()
	current := g.sessions[s.hostID] == s
	if current {
		delete(g.sessions, s.hostID)
	}
	g.mu.Unlock()
	s.close()

	// A replaced session must not mark the host offline under its successor.
	if !current {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.store.MarkDisconnected(ctx, s.hostID); err != nil {
		g.log.Error("mark disconnected", "host_id", s.hostID, "err", err)
	}
}

// pushGreen sends the host's green set to the host's own session.
func (g *Gateway) pushGreen(ctx context.Context, s *session) {
	ids, err := g.store.GreenTemplateIDs(ctx, s.orgID, s.hostID, maxGreenIDs)
	if err != nil {
		g.log.Warn("load green set", "host_id", s.hostID, "err", err)
		return
	}
	s.setGreen(ids)
}

// Connected reports whether the host has a live session on this gateway.
func (g *Gateway) Connected(hostID uuid.UUID) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.sessions[hostID]
	return ok
}

// Send delivers a command to a connected host and waits for its result.
// Returns deploys.ErrNotDelivered when the command never reached the session
// outbox (no session, closed before enqueue, or enqueue failed). A timeout
// after enqueue returns context.DeadlineExceeded without ErrNotDelivered.
func (g *Gateway) Send(ctx context.Context, hostID uuid.UUID, cmd *agentv1.Command) (*agentv1.CommandResult, error) {
	g.mu.Lock()
	s := g.sessions[hostID]
	g.mu.Unlock()
	if s == nil {
		return nil, fmt.Errorf("%w: %w", deploys.ErrNotDelivered, ErrNotConnected)
	}
	return s.call(ctx, cmd)
}

type peerCertKey struct{}

// peerIdentity passes the verified client certificate, if any, to handlers.
func peerIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
			r = r.WithContext(context.WithValue(r.Context(), peerCertKey{}, r.TLS.VerifiedChains[0][0]))
		}
		next.ServeHTTP(w, r)
	})
}

// orgAutonomy reads the organisation's level; an error yields the safe
// default, report.
func (g *Gateway) orgAutonomy(ctx context.Context, orgID uuid.UUID) string {
	level, err := g.store.OrgAutonomy(ctx, orgID)
	if err != nil {
		g.log.Warn("load autonomy level, using report", "org_id", orgID, "err", err)
		return "report"
	}
	switch level {
	case "report", "suggest", "act":
		return level
	}
	g.log.Warn("unknown autonomy level, using report", "org_id", orgID)
	return "report"
}

// PushPolicy re-reads the organisation's autonomy level and sends it in a
// Policy message to every connected session of the organisation. The settings
// API calls it after changing the level.
func (g *Gateway) PushPolicy(orgID uuid.UUID) {
	// Serialised so that a stale read cannot overwrite a newer level.
	g.policyMu.Lock()
	defer g.policyMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	level := g.orgAutonomy(ctx, orgID)
	g.mu.Lock()
	var targets []*session
	for _, s := range g.sessions {
		if s.orgID == orgID {
			targets = append(targets, s)
		}
	}
	g.mu.Unlock()
	for _, s := range targets {
		s.setPolicy(level)
	}
}

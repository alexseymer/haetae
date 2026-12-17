package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"connectrpc.com/connect"

	"github.com/alexseymer/haetae/internal/agent/deploy"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/gen/haetae/agent/v1/agentv1connect"
	"github.com/alexseymer/haetae/internal/pki"
)

// ErrAlreadyEnrolled is returned by Enroll when dir already holds an identity.
var ErrAlreadyEnrolled = errors.New("agent: already enrolled")

// Backoff limits for reconnecting. A session that lasted longer than
// stableSession resets the backoff.
const (
	backoffMin    = time.Second
	backoffMax    = 30 * time.Second
	stableSession = time.Minute
)

// httpClient builds an HTTP/2 client. HTTP/2 pings detect a dead connection
// (for example after a network cut without a reset) so the session fails
// fast and the agent reconnects.
func httpClient(cfg *tls.Config) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     cfg,
		ForceAttemptHTTP2:   true,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: 15 * time.Second,
			PingTimeout:     10 * time.Second,
		},
	}
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP2(true)
	return &http.Client{Transport: tr}
}

func serverName(serverURL string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", fmt.Errorf("agent: server URL must look like https://host:port, got %q", serverURL)
	}
	return u.Hostname(), nil
}

// Enroll trades a single-use token for a client certificate and saves the
// resulting identity in dir. caPin is the "sha256:..." fingerprint of the
// control plane's CA, printed with the enrollment command.
func Enroll(ctx context.Context, serverURL, token, caPin, dir string) (*Identity, error) {
	if _, err := LoadIdentity(dir); err == nil {
		return nil, ErrAlreadyEnrolled
	} else if !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	name, err := serverName(serverURL)
	if err != nil {
		return nil, err
	}

	key, csr, err := pki.NewKeyAndCSR()
	if err != nil {
		return nil, err
	}
	hc := httpClient(pki.PinnedTLSConfig(caPin, name))
	// Enrollment is one call; do not keep its connection around.
	defer hc.CloseIdleConnections()
	client := agentv1connect.NewAgentGatewayServiceClient(hc, serverURL)

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := client.Enroll(ctx, connect.NewRequest(&agentv1.EnrollRequest{
		Token:  token,
		CsrDer: csr,
		Host:   collectHostInfo(),
	}))
	if err != nil {
		return nil, fmt.Errorf("agent: enroll: %w", err)
	}

	id := &Identity{
		HostID:     resp.Msg.GetHostId(),
		ServerURL:  serverURL,
		ServerName: name,
		CertDER:    resp.Msg.GetCertificateDer(),
		CADER:      resp.Msg.GetCaCertificateDer(),
		Key:        key,
	}
	// The CA we were given must be the one we pinned.
	if pki.Fingerprint(id.CADER) != caPin {
		return nil, errors.New("agent: enroll: server returned a CA that does not match the pin")
	}
	if err := id.Save(dir); err != nil {
		return nil, err
	}
	return id, nil
}

// UpdateHandler runs one update_service command. The apply logic is a later
// task; until a handler is set, dispatch refuses the command as unsupported.
type UpdateHandler interface {
	Handle(ctx context.Context, cmd *agentv1.Command) *agentv1.CommandResult
}

// RunOptions connects the session to the rest of the agent. All fields are
// optional.
type RunOptions struct {
	// Outbox is drained into the stream while a session is up.
	Outbox *Outbox
	// OnConnected runs after each successful connect, e.g. to request a
	// fresh state snapshot.
	OnConnected func()
	// DockerVersion is reported in Hello.
	DockerVersion func(context.Context) string
	// OnGreen receives the server's set of routine log templates.
	OnGreen func(ids []string)
	// Handler runs commands other than Ping, e.g. QueryLogs. It returns nil
	// for kinds it does not know, which the agent then refuses.
	Handler func(ctx context.Context, cmd *agentv1.Command) *agentv1.CommandResult
	// Deploys handles Deploy and RemoveProject commands when set.
	Deploys *deploy.Manager
	// Updates runs update_service commands when set.
	// Without it the command is refused as unsupported.
	Updates UpdateHandler
	// Watcher receives WatchSet updates when set.
	Watcher *deploy.Watcher
	// Policy enforces the autonomy level. Nil means a default policy: level
	// report from the server, no local cap.
	Policy *Policy
	// RestartContainer runs restart_container commands (class operator).
	// Without it the command is refused as unsupported.
	RestartContainer func(ctx context.Context, containerID string) error
	// StateDir is where the identity lives. When set, the agent renews its
	// client certificate before it expires and saves the new one there.
	// Empty disables renewal.
	StateDir string
	// RenewBefore and RenewCheckEvery tune renewal; zero means the defaults
	// (30 days and 24 hours). Tests use short values.
	RenewBefore     time.Duration
	RenewCheckEvery time.Duration

	renewer *renewer
}

// Run keeps a session to the control plane until ctx is cancelled,
// reconnecting with jittered exponential backoff.
func Run(ctx context.Context, id *Identity, log *slog.Logger, opts RunOptions) error {
	tlsCfg, err := pki.ClientTLSConfig(id.CADER, id.CertDER, id.Key, id.ServerName)
	if err != nil {
		return err
	}
	if opts.StateDir != "" {
		rn, err := newRenewer(id, opts.StateDir, opts.RenewBefore, opts.RenewCheckEvery, log.With("component", "renew"))
		if err != nil {
			return err
		}
		opts.renewer = rn
		// Each new connection presents the latest certificate.
		tlsCfg.Certificates = nil
		tlsCfg.GetClientCertificate = rn.clientCertificate
	}
	hc := httpClient(tlsCfg)
	client := agentv1connect.NewAgentGatewayServiceClient(hc, id.ServerURL)

	backoff := backoffMin
	for {
		started := time.Now()
		err := session(ctx, client, log, opts)
		// Drop pooled connections so the next session handshakes afresh and
		// presents the newest certificate, not the one an old connection holds.
		hc.CloseIdleConnections()
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(started) > stableSession {
			backoff = backoffMin
		}
		// Full jitter: wait a random time in [backoff/2, backoff].
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // G404: jitter needs no cryptographic randomness
		log.Warn("session ended, reconnecting", "err", err, "in", wait.Round(time.Millisecond))

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, backoffMax)
	}
}

func session(ctx context.Context, client agentv1connect.AgentGatewayServiceClient, log *slog.Logger, opts RunOptions) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream := client.Connect(ctx)
	defer stream.CloseRequest() //nolint:errcheck // best effort on shutdown

	// connect-go allows Send concurrently with Receive, but not with itself.
	var sendMu sync.Mutex
	send := func(msg *agentv1.ConnectRequest) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(msg)
	}

	info := collectHostInfo()
	if opts.DockerVersion != nil {
		info.DockerVersion = opts.DockerVersion(ctx)
	}
	mode := ModeDeploy
	if opts.Policy != nil {
		mode = opts.Policy.Mode()
	}
	info.Mode = string(mode)
	if err := send(&agentv1.ConnectRequest{Msg: &agentv1.ConnectRequest_Hello{Hello: &agentv1.Hello{Host: info}}}); err != nil {
		return fmt.Errorf("send hello: %w", err)
	}
	first, err := stream.Receive()
	if err != nil {
		return fmt.Errorf("receive welcome: %w", err)
	}
	welcome := first.GetWelcome()
	if welcome == nil {
		return errors.New("first server message was not welcome")
	}
	interval := time.Duration(welcome.GetHeartbeatSeconds()) * time.Second
	if interval <= 0 {
		interval = 10 * time.Second
	}
	if opts.Policy == nil {
		opts.Policy = NewPolicy("", log)
	}
	opts.Policy.SetServerLevel(welcome.GetAutonomy())
	log.Info("connected", "heartbeat", interval, "autonomy", opts.Policy.Effective())

	hbErr := make(chan error, 1)
	go func() { hbErr <- heartbeat(ctx, interval, send) }()

	recvErr := make(chan error, 1)
	go func() { recvErr <- receiveCommands(ctx, cancel, stream, send, opts) }()

	fwdErr := make(chan error, 1)
	if opts.Outbox != nil {
		go func() { fwdErr <- forward(ctx, opts.Outbox, send) }()
	}
	if opts.OnConnected != nil {
		opts.OnConnected()
	}
	if opts.renewer != nil {
		// Renewal problems only log; they never end the session.
		go opts.renewer.run(ctx, send)
	}

	select {
	case err := <-hbErr:
		return err
	case err := <-recvErr:
		return err
	case err := <-fwdErr:
		return err
	case <-ctx.Done():
		return nil
	}
}

// forward sends queued state and metrics until the session ends. A message
// whose send fails is lost; the next snapshot after reconnecting restores the
// full state, and a metrics gap is acceptable.
func forward(ctx context.Context, out *Outbox, send func(*agentv1.ConnectRequest) error) error {
	for {
		msg, err := out.Next(ctx)
		if err != nil {
			return nil
		}
		if err := send(msg); err != nil {
			return fmt.Errorf("send queued message: %w", err)
		}
	}
}

func heartbeat(ctx context.Context, interval time.Duration, send func(*agentv1.ConnectRequest) error) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			msg := &agentv1.ConnectRequest{Msg: &agentv1.ConnectRequest_Heartbeat{Heartbeat: &agentv1.Heartbeat{SentUnixMs: time.Now().UnixMilli()}}}
			if err := send(msg); err != nil {
				return fmt.Errorf("send heartbeat: %w", err)
			}
		}
	}
}

// maxRunningCommands bounds concurrently executing commands; further
// commands wait, which also applies backpressure to the stream.
const maxRunningCommands = 4

func receiveCommands(ctx context.Context, cancel context.CancelFunc, stream *connect.BidiStreamForClient[agentv1.ConnectRequest, agentv1.ConnectResponse], send func(*agentv1.ConnectRequest) error, opts RunOptions) error {
	slots := make(chan struct{}, maxRunningCommands)
	var wg sync.WaitGroup
	// Cancel first so a command blocked in send unblocks before we wait.
	defer func() {
		cancel()
		wg.Wait()
	}()

	for {
		msg, err := stream.Receive()
		if err != nil {
			return fmt.Errorf("receive: %w", err)
		}
		if p := msg.GetPolicy(); p != nil {
			if opts.Policy != nil {
				opts.Policy.SetServerLevel(p.GetAutonomy())
			}
			continue
		}
		if rc := msg.GetRenewCertificate(); rc != nil {
			if opts.renewer != nil {
				opts.renewer.deliver(rc)
			}
			continue
		}
		if g := msg.GetGreen(); g != nil {
			if opts.OnGreen != nil {
				opts.OnGreen(g.GetTemplateIds())
			}
			continue
		}
		if w := msg.GetWatch(); w != nil {
			if opts.Watcher != nil {
				opts.Watcher.SetWatchSet(w)
			}
			continue
		}
		cmd := msg.GetCommand()
		if cmd == nil {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			res := dispatch(ctx, cmd, opts)
			// A failed send means the session is ending; Receive reports it.
			_ = send(&agentv1.ConnectRequest{Msg: &agentv1.ConnectRequest_Result{Result: res}})
		}()
	}
}

// dispatch runs a command: Deploy/Remove through Deploys, UpdateService
// through Updates, Ping itself, the rest through the handler. Kinds none of
// them know are refused, so this stays the agent's command allowlist.
func dispatch(ctx context.Context, cmd *agentv1.Command, opts RunOptions) *agentv1.CommandResult {
	policy := opts.Policy
	if policy == nil {
		policy = NewPolicy("", nil)
	}
	// The autonomy check runs before any handler, on every command.
	if msg := policy.Check(cmd); msg != "" {
		return &agentv1.CommandResult{CommandId: cmd.GetId(), Error: msg}
	}
	if rc := cmd.GetRestartContainer(); rc != nil {
		res := &agentv1.CommandResult{CommandId: cmd.GetId()}
		if opts.RestartContainer == nil {
			res.Error = "unsupported command"
			return res
		}
		if err := opts.RestartContainer(ctx, rc.GetContainerId()); err != nil {
			res.Error = err.Error()
		}
		return res
	}
	if d := cmd.GetDeploy(); d != nil {
		res := &agentv1.CommandResult{CommandId: cmd.GetId()}
		if opts.Deploys == nil {
			res.Error = "unsupported command"
			return res
		}
		if err := opts.Deploys.Handle(ctx, d); err != nil {
			res.Error = err.Error()
		}
		return res
	}
	if r := cmd.GetRemoveProject(); r != nil {
		res := &agentv1.CommandResult{CommandId: cmd.GetId()}
		if opts.Deploys == nil {
			res.Error = "unsupported command"
			return res
		}
		if err := opts.Deploys.Remove(ctx, r.GetProject()); err != nil {
			res.Error = err.Error()
		}
		return res
	}
	if _, ok := cmd.GetKind().(*agentv1.Command_UpdateService); ok {
		if opts.Updates == nil {
			return &agentv1.CommandResult{CommandId: cmd.GetId(), Error: "unsupported command"}
		}
		return opts.Updates.Handle(ctx, cmd)
	}
	if _, ok := cmd.GetKind().(*agentv1.Command_Ping); !ok && opts.Handler != nil {
		if res := opts.Handler(ctx, cmd); res != nil {
			res.CommandId = cmd.GetId()
			return res
		}
	}
	return execute(cmd)
}

// execute runs one command. Only kinds listed here exist; anything else is
// refused. This switch is the agent's command allowlist.
func execute(cmd *agentv1.Command) *agentv1.CommandResult {
	res := &agentv1.CommandResult{CommandId: cmd.GetId()}
	switch cmd.GetKind().(type) {
	case *agentv1.Command_Ping:
		// Nothing to do: answering proves the session works end to end.
	default:
		res.Error = "unsupported command"
	}
	return res
}

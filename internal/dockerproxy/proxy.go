package dockerproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/alexseymer/haetae/internal/dockerallow"
)

const (
	// maxSmallBody bounds request bodies on paths that never carry build
	// contexts or image pulls (container create and the like).
	maxSmallBody = 1 << 20 // 1 MiB

	socketMode     = 0o660
	runtimeDirMode = 0o750

	maxConnsPerProfile = 128
	maxHeaderBytes     = 64 << 10 // 64 KiB

	shutdownGrace = 10 * time.Second
)

// Config is the runtime configuration for haetae-dockerproxy (ADR 0003).
type Config struct {
	Upstream   string // real Docker socket, e.g. /var/run/docker.sock
	RuntimeDir string // e.g. /run/haetae
	Group      string // socket group name, e.g. haetae-agent
}

// Server serves the three profile sockets.
type Server struct {
	cfg      Config
	gid      int
	uid      int
	upstream string

	Agent     Counters
	Observe   Counters
	Inventory Counters
	Deploy    Counters

	servers []*http.Server
	lns     []net.Listener

	// listenHook, if set, is called with the socket path immediately after
	// Listen returns and before chmod (tests use this to observe bind mode).
	listenHook func(sock string)

	// refuseLoggers keeps per-profile loggers for test inspection.
	refuseLoggers map[string]*refuseLogger
}

// New prepares a Server (does not listen yet).
func New(cfg Config) (*Server, error) {
	if cfg.Upstream == "" {
		return nil, fmt.Errorf("dockerproxy: upstream socket is required")
	}
	if cfg.RuntimeDir == "" {
		return nil, fmt.Errorf("dockerproxy: runtime dir is required")
	}
	if cfg.Group == "" {
		return nil, fmt.Errorf("dockerproxy: group is required")
	}
	g, err := user.LookupGroup(cfg.Group)
	if err != nil {
		return nil, fmt.Errorf("dockerproxy: group %q does not exist: %w", cfg.Group, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return nil, fmt.Errorf("dockerproxy: group %q: bad gid %q", cfg.Group, g.Gid)
	}
	return &Server{
		cfg:           cfg,
		gid:           gid,
		uid:           os.Getuid(),
		upstream:      cfg.Upstream,
		refuseLoggers: make(map[string]*refuseLogger, 3),
	}, nil
}

// CountersFor returns the counters for a profile name.
func (s *Server) CountersFor(name string) *Counters {
	switch name {
	case dockerallow.NameAgent:
		return &s.Agent
	case dockerallow.NameObserve:
		return &s.Observe
	case dockerallow.NameInventory:
		return &s.Inventory
	case dockerallow.NameDeploy:
		return &s.Deploy
	default:
		return nil
	}
}

// Start creates the runtime dir and three sockets, then serves them.
// Umask 0117 is set once around all Listen calls so bind-time socket mode is
// never wider than 0660.
func (s *Server) Start() error {
	if err := s.ensureRuntimeDir(); err != nil {
		return err
	}
	return withSocketUmask(func() error {
		for _, p := range dockerallow.All() {
			if err := s.serveProfile(p); err != nil {
				_ = s.Close()
				return err
			}
		}
		return nil
	})
}

func (s *Server) ensureRuntimeDir() error {
	if err := os.MkdirAll(s.cfg.RuntimeDir, runtimeDirMode); err != nil {
		return fmt.Errorf("dockerproxy: mkdir runtime dir: %w", err)
	}
	if err := os.Chmod(s.cfg.RuntimeDir, runtimeDirMode); err != nil {
		return fmt.Errorf("dockerproxy: chmod runtime dir: %w", err)
	}
	if err := os.Chown(s.cfg.RuntimeDir, s.uid, s.gid); err != nil {
		return fmt.Errorf("dockerproxy: chown runtime dir to uid %d gid %d (proxy user must be a member of group %q): %w",
			s.uid, s.gid, s.cfg.Group, err)
	}
	fi, err := os.Lstat(s.cfg.RuntimeDir)
	if err != nil {
		return fmt.Errorf("dockerproxy: lstat runtime dir: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("dockerproxy: runtime dir %q is a symlink", s.cfg.RuntimeDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("dockerproxy: runtime dir %q is not a directory", s.cfg.RuntimeDir)
	}
	if fi.Mode().Perm() != runtimeDirMode {
		return fmt.Errorf("dockerproxy: runtime dir mode %o want %o", fi.Mode().Perm(), runtimeDirMode)
	}
	if uid, ok := fileUID(fi.Sys()); ok && uid != s.uid {
		return fmt.Errorf("dockerproxy: runtime dir uid %d want %d", uid, s.uid)
	}
	return nil
}

func (s *Server) serveProfile(p dockerallow.Profile) error {
	sock := filepath.Join(s.cfg.RuntimeDir, p.Name+".sock")
	if err := removeStaleSocket(sock); err != nil {
		return err
	}

	ln, err := new(net.ListenConfig).Listen(context.Background(), "unix", sock)
	if err != nil {
		return fmt.Errorf("dockerproxy: listen %s: %w", sock, err)
	}
	if s.listenHook != nil {
		s.listenHook(sock)
	}
	if err := os.Chmod(sock, socketMode); err != nil {
		_ = ln.Close()
		return fmt.Errorf("dockerproxy: chmod %s: %w", sock, err)
	}
	if err := os.Chown(sock, s.uid, s.gid); err != nil {
		_ = ln.Close()
		return fmt.Errorf("dockerproxy: chown %s to uid %d gid %d (proxy user must be a member of group %q): %w",
			sock, s.uid, s.gid, s.cfg.Group, err)
	}

	ln = newLimitedListener(ln, maxConnsPerProfile)
	counters := s.CountersFor(p.Name)
	h := s.handler(p, counters)
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	s.lns = append(s.lns, ln)
	s.servers = append(s.servers, srv)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Error("haetae-dockerproxy: serve error", "profile", p.Name, "err", err)
		}
	}()
	return nil
}

// removeStaleSocket removes a leftover unix socket from a dead process.
// If something is still accepting on the path, it returns an error instead of
// stealing the socket.
func removeStaleSocket(path string) error {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("dockerproxy: lstat %s: %w", path, err)
	}
	d := net.Dialer{Timeout: 200 * time.Millisecond}
	c, err := d.DialContext(context.Background(), "unix", path)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("dockerproxy: %s is in use by a live process", path)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("dockerproxy: remove stale socket %s: %w", path, err)
	}
	return nil
}

func (s *Server) handler(p dockerallow.Profile, ctr *Counters) http.Handler {
	upstreamErrLog := newRateLimitedLogger("haetae-dockerproxy: upstream error")

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "docker"
			upgrade := pr.Out.Header.Get("Upgrade")
			connection := pr.Out.Header.Get("Connection")
			stripHopByHop(pr.Out.Header)
			// Only re-attach Upgrade for requests that already passed
			// upgradeAllowed in the outer handler.
			if upgrade != "" && pr.In.Context().Value(ctxUpgradeOK{}) == true {
				pr.Out.Header.Set("Upgrade", upgrade)
				if connection != "" {
					pr.Out.Header.Set("Connection", connection)
				} else {
					pr.Out.Header.Set("Connection", "Upgrade")
				}
			}
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				c, err := d.DialContext(ctx, "unix", s.upstream)
				if err != nil {
					return nil, err
				}
				if ctx.Value(ctxUpgradeOK{}) == true {
					return newBoundedConn(c, tunnelIdleTimeout, tunnelMaxLifetime), nil
				}
				return c, nil
			},
			DisableCompression:  true,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: 8,
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			upstreamErrLog.log(err)
			http.Error(w, "haetae-dockerproxy: upstream error", http.StatusBadGateway)
		},
	}
	refusedLog := newRefuseLogger(p, &ctr.Refused)
	s.refuseLoggers[p.Name] = refusedLog

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := ""
		if r.URL != nil {
			path = r.URL.Path
			if r.URL.RawQuery != "" {
				path = path + "?" + r.URL.RawQuery
			}
		}

		if !pathClean(r.URL) {
			ctr.Refused.Add(1)
			refusedLog.log(r.Method, path)
			writeRefuse(w)
			return
		}

		rule, ok := dockerallow.MatchURL(p, r.Method, r.URL)
		if !ok {
			ctr.Refused.Add(1)
			refusedLog.log(r.Method, path)
			writeRefuse(w)
			return
		}

		if wantsUpgrade(r) {
			if !upgradeAllowed(p, rule, r) {
				ctr.Refused.Add(1)
				refusedLog.log(r.Method, path)
				writeRefuse(w)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), ctxUpgradeOK{}, true))
		}

		if p.Name == dockerallow.NameDeploy && isContainerCreate(r.Method, r.URL.Path) {
			if !checkContainerCreateBody(w, r) {
				ctr.Refused.Add(1)
				refusedLog.log(r.Method, path)
				return
			}
		} else if r.Body != nil && r.Body != http.NoBody &&
			!dockerallow.NeedsLargeRequestBody(r.Method, r.URL.Path) {
			r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
		}

		ctr.Accepted.Add(1)
		proxy.ServeHTTP(w, r)
	})
}

type ctxUpgradeOK struct{}

func writeRefuse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	// Close so pipelined bytes after a refused request are not read/forwarded.
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "haetae-dockerproxy: call not allowed",
	})
}

// Close shuts down all profile servers with a short grace, then force-closes.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	err := s.Shutdown(ctx)
	for _, ln := range s.lns {
		_ = ln.Close()
	}
	s.servers = nil
	s.lns = nil
	return err
}

// Shutdown is graceful stop on the given context (SIGTERM path). When the
// context expires, remaining servers are closed immediately so open streams
// and tunnels cannot hang forever.
func (s *Server) Shutdown(ctx context.Context) error {
	var first error
	for _, srv := range s.servers {
		if err := srv.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
	}
	// Force-close after grace: Shutdown may return on timeout while hijacked
	// upgrade tunnels are still open.
	for _, srv := range s.servers {
		_ = srv.Close()
	}
	for _, ln := range s.lns {
		_ = ln.Close()
	}
	return first
}

// DialCheck dials each profile socket and GETs /version. Returns nil on success.
func DialCheck(runtimeDir string) error {
	for _, p := range dockerallow.All() {
		sock := filepath.Join(runtimeDir, p.Name+".sock")
		if err := checkOne(sock); err != nil {
			return fmt.Errorf("%s: %w", p.Name, err)
		}
	}
	return nil
}

func checkOne(sock string) error {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://docker/version", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET /version: status %d", resp.StatusCode)
	}
	return nil
}

// rateLimitedLogger logs at most once per refuseLogInterval for a fixed message.
type rateLimitedLogger struct {
	msg        string
	last       atomic.Int64
	suppressed atomic.Uint64
}

func newRateLimitedLogger(msg string) *rateLimitedLogger {
	return &rateLimitedLogger{msg: msg}
}

func (l *rateLimitedLogger) log(err error) {
	now := time.Now().UnixNano()
	last := l.last.Load()
	if last != 0 && time.Duration(now-last) < refuseLogInterval {
		l.suppressed.Add(1)
		return
	}
	if !l.last.CompareAndSwap(last, now) {
		l.suppressed.Add(1)
		return
	}
	n := l.suppressed.Swap(0)
	if n > 0 {
		slog.Warn(l.msg, "err", err, "suppressed", n)
		return
	}
	slog.Warn(l.msg, "err", err)
}

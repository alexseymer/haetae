package dockerproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/alexseymer/haetae/internal/dockerallow"
)

const (
	// maxSmallBody bounds request bodies on paths that never carry build
	// contexts or image loads.
	maxSmallBody = 8 << 20 // 8 MiB

	socketMode     = 0o660
	runtimeDirMode = 0o750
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
	Inventory Counters
	Deploy    Counters

	servers []*http.Server
	lns     []net.Listener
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
		cfg:      cfg,
		gid:      gid,
		uid:      os.Getuid(),
		upstream: cfg.Upstream,
	}, nil
}

// CountersFor returns the counters for a profile name.
func (s *Server) CountersFor(name string) *Counters {
	switch name {
	case dockerallow.NameAgent:
		return &s.Agent
	case dockerallow.NameInventory:
		return &s.Inventory
	case dockerallow.NameDeploy:
		return &s.Deploy
	default:
		return nil
	}
}

// Start creates the runtime dir and three sockets, then serves them.
func (s *Server) Start() error {
	if err := s.ensureRuntimeDir(); err != nil {
		return err
	}
	for _, p := range dockerallow.All() {
		if err := s.serveProfile(p); err != nil {
			_ = s.Close()
			return err
		}
	}
	return nil
}

func (s *Server) ensureRuntimeDir() error {
	old := syscall.Umask(0)
	defer syscall.Umask(old)

	if err := os.MkdirAll(s.cfg.RuntimeDir, runtimeDirMode); err != nil {
		return fmt.Errorf("dockerproxy: mkdir runtime dir: %w", err)
	}
	if err := os.Chmod(s.cfg.RuntimeDir, runtimeDirMode); err != nil {
		return fmt.Errorf("dockerproxy: chmod runtime dir: %w", err)
	}
	if err := os.Chown(s.cfg.RuntimeDir, s.uid, s.gid); err != nil {
		// Non-root may fail chown; chmod+group on sockets still applied.
		if os.Geteuid() == 0 {
			return fmt.Errorf("dockerproxy: chown runtime dir: %w", err)
		}
	}
	return nil
}

func (s *Server) serveProfile(p dockerallow.Profile) error {
	sock := filepath.Join(s.cfg.RuntimeDir, p.Name+".sock")
	_ = os.Remove(sock) // stale socket

	old := syscall.Umask(0)
	ln, err := new(net.ListenConfig).Listen(context.Background(), "unix", sock)
	syscall.Umask(old)
	if err != nil {
		return fmt.Errorf("dockerproxy: listen %s: %w", sock, err)
	}
	if err := os.Chmod(sock, socketMode); err != nil {
		_ = ln.Close()
		return fmt.Errorf("dockerproxy: chmod %s: %w", sock, err)
	}
	if err := os.Chown(sock, s.uid, s.gid); err != nil {
		if os.Geteuid() == 0 {
			_ = ln.Close()
			return fmt.Errorf("dockerproxy: chown %s: %w", sock, err)
		}
		// Best-effort chgrp when not root: try via Chown with -1 uid if supported.
		if err := chownGroup(sock, s.gid); err != nil {
			_ = ln.Close()
			return fmt.Errorf("dockerproxy: chgrp %s to %s: %w", sock, s.cfg.Group, err)
		}
	}

	counters := s.CountersFor(p.Name)
	h := s.handler(p, counters)
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.lns = append(s.lns, ln)
	s.servers = append(s.servers, srv)
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func chownGroup(path string, gid int) error {
	return os.Chown(path, -1, gid)
}

func (s *Server) handler(p dockerallow.Profile, ctr *Counters) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "docker"
			// Strip hop-by-hop on the outbound request; preserve Upgrade so
			// ReverseProxy can still detect protocol switches.
			upgrade := pr.Out.Header.Get("Upgrade")
			connection := pr.Out.Header.Get("Connection")
			stripHopByHop(pr.Out.Header)
			if upgrade != "" {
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
				return d.DialContext(ctx, "unix", s.upstream)
			},
			DisableCompression: true,
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, "haetae-dockerproxy: upstream error", http.StatusBadGateway)
			_ = err
		},
	}
	refusedLog := newRefuseLogger(p, &ctr.Refused)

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

		if _, ok := dockerallow.MatchURL(p, r.Method, r.URL); !ok {
			ctr.Refused.Add(1)
			refusedLog.log(r.Method, path)
			writeRefuse(w)
			return
		}

		if r.Body != nil && r.Body != http.NoBody &&
			!dockerallow.NeedsLargeRequestBody(r.Method, r.URL.Path) {
			r.Body = http.MaxBytesReader(w, r.Body, maxSmallBody)
		}

		ctr.Accepted.Add(1)
		proxy.ServeHTTP(w, r)
	})
}

func writeRefuse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "haetae-dockerproxy: call not allowed",
	})
}

// Close shuts down all profile servers.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var first error
	for _, srv := range s.servers {
		if err := srv.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
	}
	for _, ln := range s.lns {
		_ = ln.Close()
	}
	s.servers = nil
	s.lns = nil
	return first
}

// Shutdown is graceful stop on the given context (SIGTERM path).
func (s *Server) Shutdown(ctx context.Context) error {
	var first error
	for _, srv := range s.servers {
		if err := srv.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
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

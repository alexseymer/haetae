// Package dockerapi is a small Docker Engine API client over the Unix socket.
// It deliberately avoids the official SDK to keep the agent under 50 MB RSS.
package dockerapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alexseymer/haetae/internal/dockerallow"
)

// ErrSocketUnavailable is returned when the configured Docker socket cannot be
// dialled (missing path, proxy down, permission). The client does not fall
// back to another socket.
var ErrSocketUnavailable = errors.New("dockerapi: socket unavailable")

// SocketUnavailableError is the typed dial failure for the configured socket.
type SocketUnavailableError struct {
	Path string
	Err  error
}

func (e *SocketUnavailableError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("dockerapi: socket unavailable: %s", e.Path)
	}
	return fmt.Sprintf("dockerapi: socket unavailable: %s: %v", e.Path, e.Err)
}

func (e *SocketUnavailableError) Unwrap() error { return e.Err }

func (e *SocketUnavailableError) Is(target error) bool {
	return target == ErrSocketUnavailable
}

// APIVersion is pinned: Docker 20.10+; one-shot stats need 1.41.
const APIVersion = dockerallow.AgentAPIVersion

const maxBody = 8 << 20 // 8 MiB

// requestTimeout bounds every non-streaming call (a hung daemon must not pin
// goroutines); pullTimeout bounds image pulls. Events/logs streams are exempt.
const (
	requestTimeout = 30 * time.Second
	pullTimeout    = 15 * time.Minute
)

// Client talks to the Docker Engine API over a Unix socket.
type Client struct {
	http       *http.Client
	base       string
	socketPath string
}

// New returns a client for the Docker socket at path (e.g. /var/run/docker.sock).
// Every request passes through an allowlist filter (AllowedCalls) before the
// transport dials the socket; disallowed calls fail closed with CallNotAllowedError.
// Dial failures are SocketUnavailableError; the client never falls back to another path.
func New(socketPath string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "unix", socketPath)
			if err != nil {
				return nil, &SocketUnavailableError{Path: socketPath, Err: err}
			}
			return conn, nil
		},
		DisableCompression: true,
		// Drop idle conns so a restarted proxy is dialled again instead of
		// a stale connection failing the next POST with an untyped EOF.
		IdleConnTimeout: 30 * time.Second,
	}
	return &Client{
		// socketErrTransport maps a reset on a live conn; allowTransport still
		// refuses calls outside the allowlist before the dial.
		// no Timeout: Events is a stream; rely on ctx.
		http:       &http.Client{Transport: &socketErrTransport{base: &allowTransport{base: tr}, socketPath: socketPath}},
		base:       "http://docker/" + APIVersion,
		socketPath: socketPath,
	}
}

// socketErrTransport turns a dead socket on an already-dialled connection
// (the proxy restarted, the peer reset the conn) into SocketUnavailableError.
// Dial failures are already that type; this covers RoundTrip after the dial.
type socketErrTransport struct {
	base       http.RoundTripper
	socketPath string
}

func (t *socketErrTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	var unavailable *SocketUnavailableError
	if errors.As(err, &unavailable) {
		return nil, err
	}
	if isSocketDown(err) {
		return nil, &SocketUnavailableError{Path: t.socketPath, Err: err}
	}
	return nil, err
}

// isSocketDown reports dial and mid-connection failures that mean the
// configured socket is not usable. It is only called on errors returned by
// RoundTrip, that is before any response header arrived. An EOF at that point
// means the peer closed the connection without answering (a unix socket has no
// RST: a closed or restarted proxy shows up as EOF), so it counts as down. The
// normal end of an Events or logs stream is an EOF while reading the response
// body, which never passes through here.
func isSocketDown(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF)
}

// SocketPath returns the Unix socket path this client dials (never a fallback).
func (c *Client) SocketPath() string { return c.socketPath }

// Version holds the daemon version response.
type Version struct {
	Version    string `json:"Version"`
	APIVersion string `json:"ApiVersion"`
}

// Version returns the daemon version (GET /version).
func (c *Client) Version(ctx context.Context) (Version, error) {
	var v Version
	if err := c.getJSON(ctx, "/version", &v); err != nil {
		return Version{}, err
	}
	return v, nil
}

// Port is a published container port.
type Port struct {
	IP          string `json:"IP"`
	PrivatePort uint16 `json:"PrivatePort"`
	PublicPort  uint16 `json:"PublicPort"`
	Type        string `json:"Type"`
}

// ContainerSummary is one entry from GET /containers/json.
type ContainerSummary struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	Created int64    `json:"Created"`
	State   string   `json:"State"`
	Status  string   `json:"Status"`
	Labels  Labels   `json:"Labels"`
	Ports   []Port   `json:"Ports"`
}

// Labels decodes only the labels the agent uses. Arbitrary labels can hold
// anything, so they are never decoded, the same as env values.
type Labels struct {
	ComposeProject     string `json:"com.docker.compose.project"`
	ComposeService     string `json:"com.docker.compose.service"`
	ComposeWorkingDir  string `json:"com.docker.compose.project.working_dir"`
	ComposeConfigFiles string `json:"com.docker.compose.project.config_files"`
	ComposeOneoff      string `json:"com.docker.compose.oneoff"`
	// ComposeConfigHash is Compose's hash of the service the container was
	// created from. It says that something changed, never what.
	ComposeConfigHash string `json:"com.docker.compose.config-hash"`
	ImageVersion      string `json:"org.opencontainers.image.version"`
	// HaetaeImageRef is the Compose file reference an update replaced by a
	// digest; the image check follows it.
	HaetaeImageRef string `json:"io.haetae.image-ref"`
	// HaetaePinnedDigest is the digest the update pinned; the check trusts
	// HaetaeImageRef only when it matches the running image.
	HaetaePinnedDigest string `json:"io.haetae.pinned-digest"`
}

// ListContainers returns container summaries (GET /containers/json?all=1|0).
func (c *Client) ListContainers(ctx context.Context, all bool) ([]ContainerSummary, error) {
	allQ := "0"
	if all {
		allQ = "1"
	}
	var list []ContainerSummary
	if err := c.getJSON(ctx, "/containers/json?all="+allQ, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// PortBinding is one host-side published port from inspect.
type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// MountPoint is a mount from container inspect (paths only; never content).
// Name is the volume name; a 64-hex Name is an anonymous volume.
type MountPoint struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
}

// DeviceMapping is one host device forwarded into the container.
type DeviceMapping struct {
	PathOnHost      string `json:"PathOnHost"`
	PathInContainer string `json:"PathInContainer"`
}

// EndpointIP is one network attachment's addresses.
type EndpointIP struct {
	IPAddress         string `json:"IPAddress"`
	GlobalIPv6Address string `json:"GlobalIPv6Address"`
}

// ContainerDetail is the inspect response for a container. It decodes only
// what the agent uses. Config.Env and Config.Cmd are absent. Config.Labels
// decodes only the known keys in Labels; any other label is dropped so an
// arbitrary label cannot leak later.
type ContainerDetail struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	Created      string `json:"Created"`
	RestartCount int    `json:"RestartCount"`
	Image        string `json:"Image"`
	// ImageManifest, when the daemon sends it, is the image manifest digest.
	ImageManifest *struct {
		Digest string `json:"digest"`
	} `json:"ImageManifestDescriptor"`
	State struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		OOMKilled  bool   `json:"OOMKilled"`
		ExitCode   int    `json:"ExitCode"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
		Health     *struct {
			Status        string `json:"Status"`
			FailingStreak int    `json:"FailingStreak"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		// Tty decides whether the log stream is multiplexed.
		Tty    bool   `json:"Tty"`
		User   string `json:"User"` // for misconfig root_user; never env
		Image  string `json:"Image"`
		Labels Labels `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		Privileged   bool                     `json:"Privileged"`
		CapAdd       []string                 `json:"CapAdd"`
		SecurityOpt  []string                 `json:"SecurityOpt"`
		NetworkMode  string                   `json:"NetworkMode"`
		PidMode      string                   `json:"PidMode"`
		IpcMode      string                   `json:"IpcMode"`
		Devices      []DeviceMapping          `json:"Devices"`
		Binds        []string                 `json:"Binds"`
		PortBindings map[string][]PortBinding `json:"PortBindings"`
	} `json:"HostConfig"`
	Mounts          []MountPoint `json:"Mounts"`
	NetworkSettings struct {
		Networks map[string]EndpointIP    `json:"Networks"`
		Ports    map[string][]PortBinding `json:"Ports"`
	} `json:"NetworkSettings"`
}

// ImageDetail is the inspect response for an image (RepoDigests, Created).
type ImageDetail struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Created     string   `json:"Created"`
}

// NetworkSummary is one entry from GET /networks.
type NetworkSummary struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Driver string `json:"Driver"`
	IPAM   struct {
		Config []struct {
			Subnet  string `json:"Subnet"`
			Gateway string `json:"Gateway"`
		} `json:"Config"`
	} `json:"IPAM"`
}

// InspectContainer returns container details (GET /containers/{id}/json).
func (c *Client) InspectContainer(ctx context.Context, id string) (ContainerDetail, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return ContainerDetail{}, fmt.Errorf("dockerapi: empty container id")
	}
	var d ContainerDetail
	path := "/containers/" + url.PathEscape(id) + "/json"
	if err := c.getJSON(ctx, path, &d); err != nil {
		return ContainerDetail{}, err
	}
	return d, nil
}

// InspectImage returns image details (GET /images/{name}/json).
// The response type omits Config.Env and other secret-bearing fields.
func (c *Client) InspectImage(ctx context.Context, ref string) (ImageDetail, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ImageDetail{}, fmt.Errorf("dockerapi: empty image ref")
	}
	var d ImageDetail
	// Slashes in a ref (org/app, registry/org/app) stay literal: the Docker daemon
	// accepts them, and the Docker socket proxy refuses an encoded %2F on purpose.
	segs := strings.Split(ref, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	path := "/images/" + strings.Join(segs, "/") + "/json"
	if err := c.getJSON(ctx, path, &d); err != nil {
		return ImageDetail{}, err
	}
	return d, nil
}

// ListNetworks returns networks (GET /networks).
func (c *Client) ListNetworks(ctx context.Context) ([]NetworkSummary, error) {
	var list []NetworkSummary
	if err := c.getJSON(ctx, "/networks", &list); err != nil {
		return nil, err
	}
	return list, nil
}

// PullImage pulls ref (repository:tag or repository@digest) into the local
// daemon. It drains the progress stream and returns when the pull finishes.
// It never creates or restarts containers.
func (c *Client) PullImage(ctx context.Context, ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return fmt.Errorf("dockerapi: empty image ref")
	}
	// Docker accepts the full ref in fromImage; tag may be empty for digests.
	from, tag := splitPullRef(ref)
	q := url.Values{}
	q.Set("fromImage", from)
	if tag != "" {
		q.Set("tag", tag)
	}
	path := "/images/create?" + q.Encode()
	ctx, cancel := context.WithTimeout(ctx, pullTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, nil)
	if err != nil {
		return fmt.Errorf("dockerapi: pull: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("dockerapi: pull: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.statusError("pull", resp)
	}
	// Drain progress JSON lines; bound total read so a stuck daemon cannot
	// grow the agent without limit.
	limited := io.LimitReader(resp.Body, 32<<20)
	dec := json.NewDecoder(limited)
	for {
		var line struct {
			Error string `json:"error"`
		}
		if err := dec.Decode(&line); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("dockerapi: pull: %w", err)
		}
		if line.Error != "" {
			return fmt.Errorf("dockerapi: pull: %s", line.Error)
		}
	}
}

// splitPullRef splits "repo:tag" or "repo@digest" for the images/create API.
func splitPullRef(ref string) (from, tag string) {
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		return ref[:i], ref[i+1:]
	}
	// registry:port/name:tag — split on the last colon after the last slash.
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon > slash && colon >= 0 {
		return ref[:colon], ref[colon+1:]
	}
	return ref, ""
}

// Stats is one container stats sample.
type Stats struct {
	Read     time.Time `json:"read"`
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs  uint32 `json:"online_cpus"`
	} `json:"cpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
	Networks map[string]struct {
		RxBytes uint64 `json:"rx_bytes"`
		TxBytes uint64 `json:"tx_bytes"`
	} `json:"networks"`
	BlkioStats struct {
		IoServiceBytesRecursive []struct {
			Op    string `json:"op"`
			Value uint64 `json:"value"`
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
	PidsStats struct {
		Current uint64 `json:"current"`
	} `json:"pids_stats"`
}

// Stats returns one sample: GET /containers/{id}/stats?stream=false&one-shot=true.
func (c *Client) Stats(ctx context.Context, id string) (Stats, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return Stats{}, fmt.Errorf("dockerapi: empty container id")
	}
	var s Stats
	path := "/containers/" + url.PathEscape(id) + "/stats?stream=false&one-shot=true"
	if err := c.getJSON(ctx, path, &s); err != nil {
		return Stats{}, err
	}
	return s, nil
}

// Event is a Docker Engine event.
type Event struct {
	Type   string `json:"Type"`
	Action string `json:"Action"`
	// Actor.Attributes (which repeat all labels) is deliberately not decoded.
	Actor struct {
		ID string `json:"ID"`
	} `json:"Actor"`
	TimeNano int64 `json:"timeNano"`
}

// Events streams container events (GET /events?filters={"type":["container"]})
// until ctx ends or the stream fails. It calls fn for each event; it returns
// the stream error (nil when ctx is cancelled).
func (c *Client) Events(ctx context.Context, fn func(Event)) error {
	return c.EventsFor(ctx, []string{"container"}, fn)
}

// EventsFor is Events for the given event types (e.g. "container", "network").
// Like Events it is a long-lived stream with no timeout.
func (c *Client) EventsFor(ctx context.Context, types []string, fn func(Event)) error {
	tj, _ := json.Marshal(types)
	filters := `{"type":` + string(tj) + `}`
	path := "/events?filters=" + url.QueryEscape(filters)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return fmt.Errorf("dockerapi: events: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("dockerapi: events: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.statusError("events", resp)
	}

	dec := json.NewDecoder(resp.Body)
	for {
		var ev Event
		if err := dec.Decode(&ev); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("dockerapi: events: %w", err)
		}
		fn(ev)
	}
}

func (c *Client) getJSON(ctx context.Context, path string, dst any) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return fmt.Errorf("dockerapi: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("dockerapi: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.statusError(path, resp)
	}

	limited := io.LimitReader(resp.Body, maxBody)
	body, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("dockerapi: read body: %w", err)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("dockerapi: decode: %w", err)
	}
	return nil
}

func (c *Client) statusError(op string, resp *http.Response) error {
	limited := io.LimitReader(resp.Body, maxBody)
	body, _ := io.ReadAll(limited)
	msg := string(body)
	var wrapped struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &wrapped) == nil && wrapped.Message != "" {
		msg = wrapped.Message
	}
	return fmt.Errorf("dockerapi: %s: status %d: %s", op, resp.StatusCode, msg)
}

// restartStopSeconds is how long Docker waits for the container to stop
// before killing it; restartTimeout covers that plus the start.
const (
	restartStopSeconds = 30
	restartTimeout     = restartStopSeconds*time.Second + 30*time.Second
)

// containerRef matches a container id (hex, 12 to 64) or a Docker container
// name. Anything else is rejected before a URL is built.
var containerRef = regexp.MustCompile(`^(?:[0-9a-f]{12,64}|[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})$`)

// RestartContainer restarts a container (POST /containers/{id}/restart) with a
// 30 s stop timeout.
func (c *Client) RestartContainer(ctx context.Context, id string) error {
	if !containerRef.MatchString(id) {
		return fmt.Errorf("dockerapi: invalid container reference")
	}
	ctx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	path := "/containers/" + id + "/restart?t=" + strconv.Itoa(restartStopSeconds)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, nil)
	if err != nil {
		return fmt.Errorf("dockerapi: restart: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("dockerapi: restart: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.statusError("restart", resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	return nil
}

// UpdatedRef returns the Compose file reference of a container that a Haetae
// update pinned to a digest (the image runs as repo@digest). The label alone is
// not trusted: a base image can carry any label. An update also records the
// digest it pinned, and an image cannot name its own digest, so only a pin
// written by an update matches. ok is false for every other container.
func (c ContainerSummary) UpdatedRef() (ref string, ok bool) {
	pin := c.Image
	i := strings.Index(pin, "@sha256:")
	if i < 0 {
		return "", false
	}
	tag := c.Labels.HaetaeImageRef
	if tag == "" || strings.Contains(tag, "@") || !SameRepoRef(tag, pin) ||
		c.Labels.HaetaePinnedDigest != pin[i+1:] {
		return "", false
	}
	return tag, true
}

// SameRepoRef reports whether two references name the same repository,
// ignoring tag and digest.
func SameRepoRef(a, b string) bool {
	strip := func(r string) string {
		if i := strings.Index(r, "@"); i >= 0 {
			r = r[:i]
		}
		if c := strings.LastIndex(r, ":"); c > strings.LastIndex(r, "/") {
			r = r[:c]
		}
		return r
	}
	return strip(a) != "" && canonicalRepo(strip(a)) == canonicalRepo(strip(b))
}

// canonicalRepo maps the Docker Hub spellings of a repository to one form.
func canonicalRepo(r string) string {
	for _, p := range []string{"index.docker.io/", "registry-1.docker.io/", "docker.io/"} {
		r = strings.TrimPrefix(r, p)
	}
	if !strings.Contains(r, "/") {
		r = "library/" + r
	}
	return r
}

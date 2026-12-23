// Package api is the control plane's JSON API for the web UI: accounts,
// sessions, and read access to hosts, metrics and logs.
//
// Every request that needs a signed-in user passes through authenticate.
// Organisation data is read and written through a Store.ForOrg view, so the
// database restricts it to the user's organisation; sign-in, sessions and
// passwords use the server's own role, because the restricted role cannot
// reach them.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/auth"
	"github.com/alexseymer/haetae/internal/chat"
	"github.com/alexseymer/haetae/internal/deploys"
	"github.com/alexseymer/haetae/internal/secrets"
	"github.com/alexseymer/haetae/internal/store"
)

// Session lifetimes: a session ends after sessionIdle without use, and never
// lasts longer than sessionMax.
const (
	sessionIdle  = 7 * 24 * time.Hour
	sessionMax   = 30 * 24 * time.Hour
	touchEvery   = time.Minute
	cookieName   = "haetae_session"
	maxBodyBytes = 1 << 20
)

// Config configures the API.
type Config struct {
	Store   *store.Store
	Log     *slog.Logger
	Version string

	// SetupCode must be presented to create the first account. Empty means
	// setup is disabled (the server generates and prints one at start).
	SetupCode string

	// WebURL, GatewayURL, CAPin and WebPin are shown in agent enrollment
	// commands. WebURL is where the UI and /install.sh are served, GatewayURL
	// where agents connect, CAPin the fingerprint of the CA that signs the
	// gateway certificate, WebPin the curl --pinnedpubkey value for the web
	// certificate (empty when it is a publicly trusted certificate).
	WebURL     string
	GatewayURL string
	CAPin      string
	WebPin     string

	// OnSetupDone runs once, after the first administrator was created.
	OnSetupDone func()

	// InsecureCookies drops the Secure flag, for plain-HTTP development only.
	InsecureCookies bool
	// TrustedProxies are the addresses of reverse proxies in front of the
	// server. Only a request that arrives from one of them has its
	// X-Forwarded-For honoured; from anyone else the header is ignored, so a
	// client cannot pick its own address for rate limiting.
	TrustedProxies []netip.Prefix

	// Now is the clock; default time.Now.
	Now func() time.Time

	// Deploys starts and rolls back deploys. Nil disables those endpoints.
	Deploys *deploys.Service
	// Secrets seals git tokens at rest. Required to create projects with tokens.
	Secrets *secrets.Box
	// RefreshWatch pushes a new WatchSet to a connected agent after project changes.
	RefreshWatch func(hostID uuid.UUID)

	// Chat handles inbound web messages, actions and channel enablement.
	// Nil disables chat write endpoints; channel list still reports web as enabled.
	Chat *chat.Service

	// OperatorSettings backs /api/settings/operator. Nil answers 503.
	OperatorSettings OperatorSettings
	// Digests backs the log summary and security digest endpoints. Nil answers 503.
	Digests Digester
	// PolicyPusher is told when an organisation's autonomy level changes.
	PolicyPusher PolicyPusher
	// HostDisconnecter closes the live agent session of a removed host. Nil
	// skips it (the agent is then refused at its next connect).
	HostDisconnecter HostDisconnecter

	// Sender delivers agent commands (forced container scans). When nil, the
	// Deploys service's Sender is used if set.
	Sender deploys.Sender
}

// API serves the JSON endpoints.
type API struct {
	cfg Config
	st  *store.Store
	log *slog.Logger
	now func() time.Time

	mu        sync.Mutex
	setupCode string
	routes    []string // patterns registered by the last Handler call

	loginByAccount *auth.Limiter // email + address
	loginByAddr    *auth.Limiter // address only
	loginByEmail   *auth.Limiter // email only: many addresses cannot add up to unlimited guesses

	linkConfirm  *auth.Limiter // failed email link confirmations per user
	bearerByAddr *auth.Limiter // failed API token attempts per address

	tokenTouchMu sync.Mutex
	tokenTouched map[uuid.UUID]time.Time // token id -> last last_used_at write

	opTestMu   sync.Mutex
	opTestLast map[uuid.UUID]time.Time // org -> last connection test
	scanMu     sync.Mutex
	scanLast   map[string]time.Time // host|container → last forced scan

	// restartRecheck, when set, replaces the credential recheck on the restart
	// path. Tests use it to revoke a session or token after authenticate and
	// before the command, or to inject a store failure. Production leaves it nil.
	restartRecheck func(context.Context, Principal) error
}

// New returns an API.
func New(cfg Config) *API {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &API{
		cfg:            cfg,
		st:             cfg.Store,
		log:            cfg.Log,
		now:            cfg.Now,
		setupCode:      cfg.SetupCode,
		loginByAccount: auth.NewLimiter(8, 15*time.Minute),
		loginByAddr:    auth.NewLimiter(40, 15*time.Minute),
		loginByEmail:   auth.NewLimiter(30, 15*time.Minute),
		linkConfirm:    auth.NewLimiter(5, store.LinkCodeTTL),
		bearerByAddr:   auth.NewLimiter(40, 15*time.Minute),
		tokenTouched:   make(map[uuid.UUID]time.Time),
	}
}

// Principal is who a request acts as: a signed-in user (cookie session) or
// the creator of an API token. For a token, TokenID and Scope are set and
// Role is the creator's current role (ADR 0004: a scope never exceeds it).
type Principal struct {
	SessionID uuid.UUID
	TokenID   uuid.UUID // uuid.Nil for a cookie session
	Scope     string    // the token's scope; "" for a cookie session
	UserID    uuid.UUID
	OrgID     uuid.UUID
	Email     string
	Role      string
	tokenHash []byte
}

type ctxKey struct{}

func principalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// route registers h for pattern and records the pattern for Routes.
func (a *API) route(mux *http.ServeMux, pattern string, h http.Handler) {
	a.routes = append(a.routes, pattern)
	mux.Handle(pattern, h)
}

// Routes returns the patterns registered by the last Handler call, in order.
func (a *API) Routes() []string { return slices.Clone(a.routes) }

// Handler returns the routes under /api/ plus /healthz.
func (a *API) Handler() http.Handler {
	a.routes = nil
	mux := http.NewServeMux()

	// Public.
	a.route(mux, "GET /healthz", http.HandlerFunc(a.handleHealth))
	a.route(mux, "GET /api/status", http.HandlerFunc(a.handleStatus))
	a.route(mux, "GET /api/openapi.json", http.HandlerFunc(a.handleOpenAPI))
	a.route(mux, "POST /api/setup", http.HandlerFunc(a.handleSetup))
	a.route(mux, "POST /api/login", http.HandlerFunc(a.handleLogin))

	// Signed-in.
	a.route(mux, "POST /api/logout", a.authenticate(http.HandlerFunc(a.handleLogout)))
	a.route(mux, "GET /api/me", a.authenticate(http.HandlerFunc(a.handleMe)))
	a.route(mux, "POST /api/password", a.authenticate(http.HandlerFunc(a.handlePassword)))
	a.route(mux, "GET /api/users", a.authenticate(http.HandlerFunc(a.handleListUsers)))
	a.route(mux, "POST /api/users", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handleCreateUser))))
	a.route(mux, "PATCH /api/users/{id}", a.authenticate(a.requireAdmin(http.HandlerFunc(a.handlePatchUser))))
	a.registerData(mux)
	a.registerProjects(mux)
	a.registerAlerts(mux)
	a.registerChat(mux)
	a.registerSecurity(mux)
	a.registerRestart(mux)
	a.registerUpdates(mux)
	a.registerChanges(mux)
	a.registerOperator(mux)
	a.registerDigest(mux)
	a.registerAudit(mux)
	a.registerStorage(mux)
	a.registerTokens(mux)

	// Anything else under /api is a 404 in JSON, never the web app.
	a.route(mux, "/api/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	}))
	return a.base(mux)
}

// base applies the rules every request must meet.
func (a *API) base(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Frame-Options", "DENY")
		if !a.cfg.InsecureCookies {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

		// State-changing requests must be JSON with a custom header. A
		// cross-site form or fetch cannot set either without a CORS
		// preflight, which this server never allows; with SameSite=Strict
		// cookies this closes cross-site request forgery.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if r.Header.Get("X-Haetae-Request") != "1" {
				writeError(w, http.StatusForbidden, "missing X-Haetae-Request header")
				return
			}
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				writeError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// authenticate puts the Principal of the request in the context. A request
// with an Authorization header is judged by that header alone (a bad bearer
// token is a 401 even when a valid session cookie is also sent). Otherwise the
// session cookie decides. The web app never sends a bearer header: it keeps
// using the HttpOnly cookie. Then writeAllowed decides whether the principal
// may make this request; it is the only check of that.
func (a *API) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p Principal
		var ok bool
		if len(r.Header.Values("Authorization")) > 0 {
			p, ok = a.bearerPrincipal(w, r)
		} else {
			p, ok = a.sessionPrincipal(w, r)
		}
		if !ok {
			return
		}
		if !writeAllowed(p, r.Method, r.Pattern) {
			writeError(w, http.StatusForbidden, "not allowed for this role or token scope")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

// sessionPrincipal reads the browser session cookie. It writes the error
// response and returns false when there is no live session.
func (a *API) sessionPrincipal(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		writeError(w, http.StatusUnauthorized, "not signed in")
		return Principal{}, false
	}
	hash := auth.HashToken(c.Value)
	now := a.now()
	s, err := a.st.SessionByTokenHash(r.Context(), hash, now)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			a.log.Error("load session", "err", err)
			writeError(w, http.StatusServiceUnavailable, "try again")
			return Principal{}, false
		}
		a.clearCookie(w)
		writeError(w, http.StatusUnauthorized, "not signed in")
		return Principal{}, false
	}
	if now.Sub(s.LastSeenAt) > touchEvery {
		exp := minTime(s.CreatedAt.Add(sessionMax), now.Add(sessionIdle))
		if err := a.st.TouchSession(r.Context(), s.ID, now, exp); err != nil {
			a.log.Warn("touch session", "err", err)
		} else {
			// Move the browser's cookie along with the server-side expiry,
			// or an active user would be signed out when the first cookie
			// lapses.
			a.setCookie(w, c.Value, exp)
		}
	}
	return Principal{SessionID: s.ID, UserID: s.UserID, OrgID: s.OrgID, Email: s.Email, Role: s.Role, tokenHash: hash}, true
}

// bearerPrincipal reads an `Authorization: Bearer hae_...` header. Every
// failure is the same 401, whatever the cause, and counts against the
// client address; the organisation comes only from the token's row. The
// X-Haetae-Request and JSON rules of base still apply to bearer requests:
// they cost a client one header and keep one code path.
func (a *API) bearerPrincipal(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	addr := a.clientAddr(r)
	if ok, retry := a.bearerByAddr.Allowed(addr); !ok {
		tooManyAttempts(w, retry)
		return Principal{}, false
	}
	value := r.Header.Get("Authorization")
	tok, found := strings.CutPrefix(value, "Bearer ")
	if !found || len(r.Header.Values("Authorization")) != 1 || len(value) > 128 ||
		!strings.HasPrefix(tok, store.APITokenPrefix) {
		a.bearerFailed(w, addr)
		return Principal{}, false
	}
	now := a.now()
	hash := auth.HashToken(tok)
	tp, err := a.st.APITokenByHash(r.Context(), hash, now)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			// A store failure is not the client's fault: the client gets 503. It
			// still counts against the address, so a flood cannot hide behind a
			// database that is down.
			a.bearerByAddr.Fail(addr)
			a.log.Error("load api token", "err", err)
			writeError(w, http.StatusServiceUnavailable, "try again")
			return Principal{}, false
		}
		a.bearerFailed(w, addr)
		return Principal{}, false
	}
	a.touchToken(r.Context(), tp.OrgID, tp.TokenID, now)
	return Principal{
		TokenID: tp.TokenID, Scope: tp.Scope, UserID: tp.UserID, OrgID: tp.OrgID,
		Email: tp.Email, Role: tp.Role, tokenHash: hash,
	}, true
}

// errSessionNoLongerValid is a cookie session whose user is missing, disabled,
// or no longer an administrator. It is not a store outage and not an API token.
var errSessionNoLongerValid = errors.New("session no longer valid")

// recheckToken re-reads the credential immediately before a handler sends a
// command (ADR 0004). A token is refused when it is revoked or expired, or its
// creator is disabled or no longer an administrator for a scope that needs one
// (store.ErrNotFound). A cookie session is re-read in its organisation and
// refused with errSessionNoLongerValid unless the user is still an enabled
// administrator. Any other error is a store failure; the caller decides the
// status.
func (a *API) recheckToken(ctx context.Context, p Principal) error {
	if p.TokenID == uuid.Nil {
		role, err := a.st.ForOrg(p.OrgID).UserRole(ctx, p.OrgID, p.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errSessionNoLongerValid
			}
			return err
		}
		if role != "admin" {
			return errSessionNoLongerValid
		}
		return nil
	}
	tp, err := a.st.APITokenByHash(ctx, p.tokenHash, a.now())
	if err != nil {
		return err
	}
	if tp.TokenID != p.TokenID {
		return store.ErrNotFound
	}
	return nil
}

func (a *API) bearerFailed(w http.ResponseWriter, addr string) {
	a.bearerByAddr.Fail(addr)
	writeError(w, http.StatusUnauthorized, "invalid API token")
}

// touchToken records a token's use at most once a minute, like sessions. The
// time is remembered only after the write succeeded; a failed write forgets
// the entry so the next request tries again. Entries older than touchEvery
// are dropped whenever a touch happens, so the map holds recent tokens only.
func (a *API) touchToken(ctx context.Context, orgID, id uuid.UUID, now time.Time) {
	a.tokenTouchMu.Lock()
	last, seen := a.tokenTouched[id]
	due := !seen || now.Sub(last) > touchEvery
	a.tokenTouchMu.Unlock()
	if !due {
		return
	}
	err := a.st.TouchAPIToken(ctx, orgID, id, now)

	a.tokenTouchMu.Lock()
	defer a.tokenTouchMu.Unlock()
	for k, t := range a.tokenTouched {
		if now.Sub(t) > touchEvery {
			delete(a.tokenTouched, k)
		}
	}
	if err != nil {
		delete(a.tokenTouched, id)
		a.log.Warn("touch api token", "err", err)
		return
	}
	a.tokenTouched[id] = now
}

// writeClass says who may call a non-GET route. Every non-GET route pattern
// is in exactly one class (ADR 0004); writeClasses is the only table and
// writeAllowed has no default.
type writeClass int

const (
	// classSessionOnly: a cookie session of any role. No token, whatever its scope.
	classSessionOnly writeClass = iota + 1
	// classSessionAdmin: a cookie session with role admin. No token, whatever its scope.
	classSessionAdmin
	// classViewerOK: any cookie role (a viewer may do it); a token needs scope admin.
	classViewerOK
	// classRestart: an administrator session, or a token with scope restart or admin.
	classRestart
	// classUpdate: an administrator session, or a token with scope update or admin.
	classUpdate
	// classAdmin: an administrator session, or a token with scope admin.
	classAdmin
	// classMember: an administrator or member session (not a viewer), or a token with scope admin.
	classMember
)

// writeClasses maps every non-GET route pattern to its class. A route that
// is not here is refused. Logout and password are session-only: they are
// allowed to every cookie role, so they need no viewer entry. The public
// routes (setup, login) do not pass through authenticate; they are listed
// as member only so that every pattern has a class.
var writeClasses = map[string]writeClass{
	"POST /api/setup":                                  classMember,
	"POST /api/login":                                  classMember,
	"POST /api/logout":                                 classSessionOnly,
	"POST /api/password":                               classSessionOnly,
	"POST /api/tokens":                                 classSessionAdmin, // administrator session only (I-03)
	"DELETE /api/tokens/{id}":                          classSessionAdmin, // administrator session only (I-03)
	"POST /api/users":                                  classAdmin,
	"PATCH /api/users/{id}":                            classAdmin,
	"PUT /api/settings/alerts":                         classAdmin,
	"POST /api/mutes":                                  classAdmin,
	"DELETE /api/mutes/{id}":                           classAdmin,
	"POST /api/chat/messages":                          classMember,
	"POST /api/chat/actions":                           classAdmin,
	"DELETE /api/chat/accounts/{id}":                   classViewerOK,
	"POST /api/chat/link":                              classMember,
	"POST /api/chat/link/confirm":                      classMember,
	"DELETE /api/hosts/{id}":                           classAdmin,
	"POST /api/hosts/enrollment":                       classAdmin,
	"POST /api/hosts/{id}/logs/summary":                classMember,
	"POST /api/security/digest":                        classMember,
	"PUT /api/settings/operator":                       classAdmin,
	"POST /api/settings/operator/test":                 classAdmin,
	"POST /api/hosts/{id}/projects":                    classAdmin,
	"PATCH /api/projects/{pid}":                        classAdmin,
	"DELETE /api/projects/{pid}":                       classAdmin,
	"POST /api/projects/{pid}/deploy":                  classAdmin,
	"POST /api/deploys/{did}/rollback":                 classAdmin,
	"POST /api/vuln-exceptions":                        classAdmin,
	"DELETE /api/vuln-exceptions/{id}":                 classAdmin,
	"POST /api/hosts/{id}/containers/{cid}/scan":       classAdmin,
	"POST /api/hosts/{id}/containers/{cid}/restart":    classRestart,
	"POST /api/hosts/{id}/containers/{cid}/update":     classUpdate,
	"PUT /api/settings/updates":                        classAdmin,
	"PUT /api/hosts/{id}/stacks/{stack}/update-policy": classAdmin,
}

// writeAllowed reports whether a principal may make a request with this
// method and route pattern. It is the only place that decides it. Reads
// (GET, HEAD) are allowed to every principal that got past authenticate; a
// pattern not in writeClasses is refused.
func writeAllowed(p Principal, method, pattern string) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return true
	}
	class, ok := writeClasses[pattern]
	if !ok {
		return false
	}
	if p.TokenID == uuid.Nil {
		// Cookie session: an allowlist of roles per class.
		switch class {
		case classSessionOnly, classViewerOK:
			return p.Role == "admin" || p.Role == "member" || p.Role == "viewer"
		case classSessionAdmin:
			return p.Role == "admin"
		case classMember:
			return p.Role == "admin" || p.Role == "member"
		case classRestart, classUpdate, classAdmin:
			return p.Role == "admin"
		default:
			return false
		}
	}
	// API token: its scope; the creator's admin role is checked by the store.
	switch class {
	case classSessionOnly, classSessionAdmin:
		return false
	case classRestart:
		return p.Scope == "restart" || p.Scope == "admin"
	case classUpdate:
		return p.Scope == "update" || p.Scope == "admin"
	default:
		return p.Scope == "admin"
	}
}

func (a *API) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, _ := principalFrom(r.Context()); p.Role != "admin" {
			writeError(w, http.StatusForbidden, "administrator only")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// scoped returns the store restricted to the request's organisation.
func (a *API) scoped(r *http.Request) (*store.Store, Principal) {
	p, _ := principalFrom(r.Context())
	return a.st.ForOrg(p.OrgID), p
}

func (a *API) setCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is on unless InsecureCookies (plain-HTTP development) is set
		Name: cookieName, Value: token, Path: "/", Expires: expires,
		HttpOnly: true, Secure: !a.cfg.InsecureCookies, SameSite: http.SameSiteStrictMode,
	})
}

func (a *API) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: same as setCookie
		Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !a.cfg.InsecureCookies, SameSite: http.SameSiteStrictMode,
	})
}

// clientAddr is the address used for rate limiting. X-Forwarded-For is used
// only when the request comes from a trusted proxy, and then the right-most
// entry that is not itself a trusted proxy is taken: the proxies append the
// address they saw, so anything a client wrote earlier in the list is ignored.
func (a *API) clientAddr(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peer = host
	}
	if len(a.cfg.TrustedProxies) == 0 || !a.trusted(peer) {
		return peer
	}
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if ip == "" {
			continue
		}
		if _, err := netip.ParseAddr(ip); err != nil {
			return peer // garbage from the proxy chain: do not trust the header at all
		}
		if !a.trusted(ip) {
			return ip
		}
	}
	return peer
}

func (a *API) trusted(addr string) bool {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range a.cfg.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// constantTimeEqual compares secrets without leaking where they differ.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// decodeJSON reads one JSON object, rejecting unknown fields and trailing data.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON")
		}
		return false
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

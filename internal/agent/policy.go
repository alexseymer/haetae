package agent

import (
	"fmt"
	"log/slog"
	"sync"

	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
)

// Autonomy levels, lowest to highest.
const (
	LevelReport  = "report"
	LevelSuggest = "suggest"
	LevelAct     = "act"
)

// Command classes. "user" commands are allowed at every level: user- or
// setting-initiated ones (deploy, remove_project, scans, pull_image,
// update_service, ping) and the read-only diagnostics the operator may
// issue (query_logs).
// restart_container stays operator-gated, except a restart whose authorization
// is exactly AUTHORIZATION_USER: a person asked, so that one command is class
// user. AUTHORIZATION_UNSPECIFIED stays refused, and no other kind changes class.
const (
	ClassUser     = "user"
	ClassOperator = "operator"
)

func levelRank(l string) int {
	switch l {
	case LevelAct:
		return 2
	case LevelSuggest:
		return 1
	default:
		return 0 // report and anything unknown
	}
}

func normalizeLevel(l string) string {
	switch l {
	case LevelAct, LevelSuggest:
		return l
	default:
		return LevelReport
	}
}

// Mode is the host mode: a local ceiling on what the agent does to its
// Host. The server cannot raise it. observe refuses every command that
// changes the host; restart refuses deploys.
type Mode string

const (
	ModeObserve Mode = "observe"
	ModeRestart Mode = "restart"
	ModeDeploy  Mode = "deploy"
)

// ParseMode validates the --mode flag value. The empty string is deploy, so
// an upgraded agent without the flag keeps today's behaviour.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "":
		return ModeDeploy, nil
	case ModeObserve, ModeRestart, ModeDeploy:
		return Mode(s), nil
	}
	return "", fmt.Errorf("invalid --mode %q: want observe, restart or deploy", s)
}

// modeAllows lists the command kinds each mode allows. Kinds not listed are
// refused. A nil map allows every kind the policy knows.
var modeAllows = map[Mode]map[string]bool{
	ModeObserve: {"ping": true, "query_logs": true, "scan_container": true, "scan_image": true},
	ModeRestart: {"ping": true, "query_logs": true, "scan_container": true, "scan_image": true, "restart_container": true, "pull_image": true},
	ModeDeploy:  nil,
}

// ParseMaxAutonomy validates the --max-autonomy flag value.
func ParseMaxAutonomy(s string) (string, error) {
	switch s {
	case LevelReport, LevelSuggest, LevelAct:
		return s, nil
	}
	return "", fmt.Errorf("invalid --max-autonomy %q: want report, suggest or act", s)
}

// Policy holds the autonomy level announced by the server and an optional
// local cap. The effective level is the lower of the two.
type Policy struct {
	mu     sync.Mutex
	server string
	cap    string
	mode   Mode
	log    *slog.Logger
}

// NewPolicy returns a policy with the given local cap (empty means act).
// An unknown cap is treated as report, the safe direction.
func NewPolicy(localCap string, log *slog.Logger) *Policy {
	if localCap == "" {
		localCap = LevelAct
	}
	if log == nil {
		log = slog.Default()
	}
	return &Policy{server: LevelReport, cap: normalizeLevel(localCap), mode: ModeDeploy, log: log}
}

// SetMode sets the host mode. Call it once at start, before the policy is
// used by a session.
func (p *Policy) SetMode(m Mode) {
	p.mu.Lock()
	p.mode = m
	p.mu.Unlock()
}

// Mode returns the host mode set with SetMode.
func (p *Policy) Mode() Mode {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

// SetServerLevel records the level announced by the server.
func (p *Policy) SetServerLevel(level string) {
	level = normalizeLevel(level)
	p.mu.Lock()
	before := p.effectiveLocked()
	p.server = level
	after := p.effectiveLocked()
	p.mu.Unlock()
	if before != after {
		p.log.Info("autonomy level changed", "from", before, "to", after, "announced", level, "local_cap", p.cap)
	}
}

func (p *Policy) effectiveLocked() string {
	if levelRank(p.cap) < levelRank(p.server) {
		return p.cap
	}
	return p.server
}

// Effective returns the lower of the announced level and the local cap.
func (p *Policy) Effective() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.effectiveLocked()
}

// commandClasses classifies every Command kind. A test enumerates the oneof
// so a new kind cannot be added without an entry here. Kinds absent from the
// table are refused.
var commandClasses = map[string]string{
	"ping":              ClassUser,
	"query_logs":        ClassUser,
	"deploy":            ClassUser,
	"remove_project":    ClassUser, // keeps volumes; user-initiated only
	"scan_container":    ClassUser,
	"scan_image":        ClassUser,
	"pull_image":        ClassUser,
	"update_service":    ClassUser,
	"restart_container": ClassOperator,
}

// commandKind returns the oneof case name of cmd, or "" if none is set.
func commandKind(cmd *agentv1.Command) string {
	fd := cmd.ProtoReflect().WhichOneof(cmd.ProtoReflect().Descriptor().Oneofs().ByName("kind"))
	if fd == nil {
		return ""
	}
	return string(fd.Name())
}

// Check returns "" if cmd is allowed at the current effective level, else
// the refusal text. Unknown kinds return "unsupported command".
func (p *Policy) Check(cmd *agentv1.Command) string {
	p.mu.Lock()
	mode := p.mode
	p.mu.Unlock()
	if allowed := modeAllows[mode]; allowed != nil && !allowed[commandKind(cmd)] {
		return fmt.Sprintf("refused: host mode is %s", mode)
	}
	return checkAllowed(p.Effective(), cmd)
}

func checkAllowed(level string, cmd *agentv1.Command) string {
	kind := commandKind(cmd)
	class, ok := commandClasses[kind]
	if !ok {
		return "unsupported command"
	}
	// Exactly AUTHORIZATION_USER on restart_container is a user action.
	// The host mode check in Check still runs first. Any other authorization,
	// including UNSPECIFIED, stays on the operator path below.
	if kind == "restart_container" && cmd.GetAuthorization() == agentv1.Authorization_AUTHORIZATION_USER {
		class = ClassUser
	}
	if class == ClassUser {
		return ""
	}
	auth := cmd.GetAuthorization()
	var authName, need string
	switch auth {
	case agentv1.Authorization_AUTHORIZATION_APPROVED:
		authName, need = "approved", LevelSuggest
	case agentv1.Authorization_AUTHORIZATION_AUTO:
		authName, need = "auto", LevelAct
	default:
		return "refused: operator command needs an authorization"
	}
	if levelRank(level) < levelRank(need) {
		return fmt.Sprintf("refused: autonomy level %s does not allow %s (%s)", level, kind, authName)
	}
	return ""
}

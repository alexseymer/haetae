// Package changes compares two snapshots of a Host and reports the changes
// worth telling the operator about. It does no I/O and touches no database.
package changes

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Port is a published container port on the Host.
type Port struct {
	HostIP   string `json:"host_ip"` // "" or "0.0.0.0" or "::" mean all interfaces
	HostPort int    `json:"host_port"`
	Proto    string `json:"proto"` // tcp, udp
}

// Container is one container as seen in a Snapshot.
type Container struct {
	Name         string `json:"name"`     // stable key: the container name without "/"
	Stack        string `json:"stack"`    // Compose project, "" if none
	Image        string `json:"image"`    // reference as run, e.g. "nginx:1.27"
	ImageID      string `json:"image_id"` // sha256:...; "" if unknown
	State        string `json:"state"`
	Ports        []Port `json:"ports"`
	Privileged   bool   `json:"privileged"`
	DockerSocket bool   `json:"docker_socket"`
	// Drift says whether the running tag still points at the running digest:
	// same, changed, tag_gone or unknown; "" when no check was stored.
	Drift string `json:"drift,omitempty"`
}

// Snapshot is the state of one Host at one time.
type Snapshot struct {
	Version     int         `json:"v"` // 1
	TakenAt     time.Time   `json:"taken_at"`
	Containers  []Container `json:"containers"`
	DiskUsedPct float64     `json:"disk_used_pct"` // -1 unknown
	Findings    []string    `json:"findings"`      // "<vuln id>|<image id>", high and critical only
}

// DeployWindow is a time span in which a Haetae deploy changed a Stack.
type DeployWindow struct {
	Stack    string
	From, To time.Time
}

// Change is one thing that changed between two snapshots.
type Change struct {
	Kind      string `json:"kind"`
	Stack     string `json:"stack,omitempty"`
	Container string `json:"container,omitempty"`
	Detail    string `json:"detail"`
	Deployed  bool   `json:"deployed"` // caused by a Haetae deploy in the same window
}

// Kind values of Change.
const (
	KindContainerNew      = "container_new"
	KindContainerGone     = "container_gone"
	KindImageChanged      = "image_changed"
	KindImageRefChanged   = "image_ref_changed"
	KindStateChanged      = "state_changed"
	KindPortPublished     = "port_published"
	KindPortRemoved       = "port_removed"
	KindDiskStep          = "disk_step"
	KindFindingNew        = "finding_new"
	KindFindingFixed      = "finding_fixed"
	KindPrivilegedAdded   = "privileged_added"
	KindDockerSocketAdded = "docker_socket_added"
	KindTagChanged        = "tag_changed"
)

// Drift values of Container.Drift that KindTagChanged reports.
const (
	driftChanged = "changed"
	driftTagGone = "tag_gone"
)

// pinnedTag matches a semver tag: the image tag then names one release.
var pinnedTag = regexp.MustCompile(`^v?\d+\.\d+\.\d+`)

var stableStates = map[string]bool{
	"running": true,
	"exited":  true,
	"paused":  true,
	"created": true,
	"dead":    true,
}

// Compute returns the changes from prev to cur, sorted by Stack, Container,
// Kind and Detail. A snapshot with Version 0 is no previous snapshot: nil.
func Compute(prev, cur Snapshot, deploys []DeployWindow) []Change {
	if prev.Version == 0 {
		return nil
	}
	var out []Change

	prevByName := make(map[string]Container, len(prev.Containers))
	for _, c := range prev.Containers {
		prevByName[c.Name] = c
	}
	curByName := make(map[string]Container, len(cur.Containers))
	for _, c := range cur.Containers {
		curByName[c.Name] = c
	}
	for _, c := range cur.Containers {
		p, ok := prevByName[c.Name]
		if !ok {
			out = append(out, Change{Kind: KindContainerNew, Stack: c.Stack, Container: c.Name,
				Detail: "new, image " + c.Image})
			continue
		}
		out = append(out, compareContainer(p, c)...)
	}
	for _, p := range prev.Containers {
		if _, ok := curByName[p.Name]; !ok {
			out = append(out, Change{Kind: KindContainerGone, Stack: p.Stack, Container: p.Name,
				Detail: "gone"})
		}
	}

	if prev.DiskUsedPct >= 0 && cur.DiskUsedPct >= 0 &&
		math.Floor(prev.DiskUsedPct/10) != math.Floor(cur.DiskUsedPct/10) {
		out = append(out, Change{Kind: KindDiskStep,
			Detail: fmt.Sprintf("disk %.0f%% → %.0f%%", prev.DiskUsedPct, cur.DiskUsedPct)})
	}

	prevFindings := make(map[string]bool, len(prev.Findings))
	for _, f := range prev.Findings {
		prevFindings[f] = true
	}
	curFindings := make(map[string]bool, len(cur.Findings))
	for _, f := range cur.Findings {
		curFindings[f] = true
	}
	for f := range curFindings {
		if !prevFindings[f] {
			out = append(out, Change{Kind: KindFindingNew, Detail: vulnID(f)})
		}
	}
	for f := range prevFindings {
		if !curFindings[f] {
			out = append(out, Change{Kind: KindFindingFixed, Detail: vulnID(f)})
		}
	}

	for i := range out {
		out[i].Deployed = deployedIn(out[i].Stack, prev.TakenAt, cur.TakenAt, deploys)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Stack != b.Stack {
			return a.Stack < b.Stack
		}
		if a.Container != b.Container {
			return a.Container < b.Container
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Detail < b.Detail
	})
	return out
}

func compareContainer(p, c Container) []Change {
	var out []Change
	add := func(kind, detail string) {
		out = append(out, Change{Kind: kind, Stack: c.Stack, Container: c.Name, Detail: detail})
	}

	switch {
	case p.Image != c.Image:
		add(KindImageRefChanged, fmt.Sprintf("image %s → %s", p.Image, c.Image))
	case p.ImageID != "" && c.ImageID != "" && p.ImageID != c.ImageID:
		add(KindImageChanged, "image "+c.Image+" replaced")
	}

	ps, cs := normalState(p.State), normalState(c.State)
	if ps != cs && stableStates[ps] && stableStates[cs] {
		add(KindStateChanged, fmt.Sprintf("state %s → %s", ps, cs))
	}

	prevPorts := portSet(p.Ports)
	curPorts := portSet(c.Ports)
	for _, k := range sortedKeys(curPorts) {
		if _, ok := prevPorts[k]; ok {
			continue
		}
		port := curPorts[k]
		if allInterfaces(port.HostIP) {
			add(KindPortPublished, fmt.Sprintf("port %d/%s now public", port.HostPort, port.Proto))
		} else {
			add(KindPortPublished, fmt.Sprintf("port %d/%s on %s", port.HostPort, port.Proto, port.HostIP))
		}
	}
	for _, k := range sortedKeys(prevPorts) {
		if _, ok := curPorts[k]; !ok {
			port := prevPorts[k]
			add(KindPortRemoved, fmt.Sprintf("port %d/%s no longer published", port.HostPort, port.Proto))
		}
	}

	if !p.Privileged && c.Privileged {
		add(KindPrivilegedAdded, "privileged")
	}
	if !p.DockerSocket && c.DockerSocket {
		add(KindDockerSocketAdded, "docker socket mounted")
	}
	if c.Drift != p.Drift && (c.Drift == driftChanged || c.Drift == driftTagGone) {
		add(KindTagChanged, tagDetail(c))
	}
	return out
}

// tagDetail says what happened to the tag of a container's image.
func tagDetail(c Container) string {
	detail := "tag " + c.Image + " now points to another image"
	if c.Drift == driftTagGone {
		detail = "tag " + c.Image + " no longer exists"
	}
	if pinnedTag.MatchString(imageTag(c.Image)) {
		detail += " (pinned version)"
	}
	return detail
}

// imageTag returns the tag of an image reference, "" when it has none.
func imageTag(ref string) string {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	colon := strings.LastIndexByte(ref, ':')
	if colon < 0 || colon < strings.LastIndexByte(ref, '/') {
		return ""
	}
	return ref[colon+1:]
}

// normalState maps restarting to running: restart flaps are already Alerts.
func normalState(s string) string {
	if s == "restarting" {
		return "running"
	}
	return s
}

func allInterfaces(ip string) bool {
	return ip == "" || ip == "0.0.0.0" || ip == "::"
}

// portSet keys ports by HostIP|HostPort|Proto; all-interfaces addresses share one key.
func portSet(ports []Port) map[string]Port {
	m := make(map[string]Port, len(ports))
	for _, p := range ports {
		ip := p.HostIP
		if allInterfaces(ip) {
			ip = ""
		}
		m[ip+"|"+strconv.Itoa(p.HostPort)+"|"+p.Proto] = p
	}
	return m
}

func sortedKeys(m map[string]Port) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// vulnID returns the vulnerability id of a "<vuln id>|<image id>" finding.
func vulnID(f string) string {
	if i := strings.IndexByte(f, '|'); i >= 0 {
		return f[:i]
	}
	return f
}

// deployedIn reports whether a deploy of stack overlaps the interval (from, to].
func deployedIn(stack string, from, to time.Time, deploys []DeployWindow) bool {
	if stack == "" {
		return false
	}
	for _, d := range deploys {
		if d.Stack == stack && !d.From.After(to) && d.To.After(from) {
			return true
		}
	}
	return false
}

// Summary returns the one-line text for the Briefing, at most maxRunes runes.
// It is "" when there are no changes.
func Summary(host string, cs []Change, maxRunes int) string {
	if len(cs) == 0 {
		return ""
	}
	noun := "changes"
	if len(cs) == 1 {
		noun = "change"
	}
	head := fmt.Sprintf("%d %s on %s", len(cs), noun, host)

	var details []string
	for _, c := range cs {
		if !c.Deployed {
			details = append(details, c.Detail)
		}
	}
	if len(details) == 0 {
		return head + ", all from deploys"
	}
	return truncateRunes(head+": "+strings.Join(details, ", "), maxRunes)
}

// truncateRunes cuts s on a rune boundary to at most maxRunes runes, ending
// with an ellipsis when it cuts.
func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes-1]) + "…"
}

// Text returns one line per change: "<stack>/<container>: <detail>", the empty
// parts omitted, with " (deployed)" appended when the change was deployed.
func Text(cs []Change) string {
	lines := make([]string, 0, len(cs))
	for _, c := range cs {
		var loc string
		switch {
		case c.Stack != "" && c.Container != "":
			loc = c.Stack + "/" + c.Container
		case c.Stack != "":
			loc = c.Stack
		default:
			loc = c.Container
		}
		line := c.Detail
		if loc != "" {
			line = loc + ": " + c.Detail
		}
		if c.Deployed {
			line += " (deployed)"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

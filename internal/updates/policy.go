// Package updates decides whether a container image candidate should be
// pulled, waited on, or ignored.
package updates

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Decisions match the image_updates.decision check constraint.
const (
	DecisionCurrent             = "current"
	DecisionWait                = "wait"
	DecisionEligible            = "eligible"
	DecisionEligibleCriticalFix = "eligible_critical_fix"
	DecisionUnknown             = "unknown"
)

const youngWindow = 48 * time.Hour

// Finding is a minimal CVE finding used for critical-fix verification.
type Finding struct {
	VulnID   string
	Severity string
}

// FindingsLookup looks up findings for a running image and a candidate.
// The vuln worker implements this later; tests use a fake.
type FindingsLookup interface {
	// RunningFindings returns findings for the image currently running
	// (identified by running digest / image id).
	RunningFindings(orgID, runningImageID string) ([]Finding, error)
	// CandidateFindings returns findings from a ScanImage of the candidate.
	// ok is false when no scan result is available yet.
	CandidateFindings(orgID, candidateDigest string) (findings []Finding, ok bool, err error)
}

// Input is everything Decide needs.
type Input struct {
	RunningDigest    string
	CandidateDigest  string
	CandidateCreated time.Time
	// CandidateFirstSeen is when the server first saw CandidateDigest. The
	// image config "created" time is chosen by the publisher and can be
	// backdated, so the age counts from the later of the two.
	CandidateFirstSeen time.Time
	Status             string // ok, unknown, error from the agent
	Error              string
	Now                time.Time
	OrgID              string
	RunningImageID     string // for FindingsLookup; often the running digest
	Lookup             FindingsLookup
}

// Result is a decision with a short reason.
type Result struct {
	Decision string
	Reason   string
	// NeedsCandidateScan is true when the candidate is young, a critical
	// finding exists on the running image, and no candidate scan is available.
	NeedsCandidateScan bool
}

// Decide returns the update policy decision for one container.
func Decide(in Input) Result {
	if in.Status != "" && in.Status != "ok" {
		return Result{Decision: DecisionUnknown, Reason: reasonOr(in.Error, "registry status "+in.Status)}
	}
	if in.CandidateDigest == "" {
		return Result{Decision: DecisionUnknown, Reason: reasonOr(in.Error, "no candidate digest")}
	}
	if in.RunningDigest == "" {
		// Locally built or retagged image: comparing it with whatever the
		// registry serves under that name would replace a different image.
		return Result{Decision: DecisionUnknown, Reason: "running image has no registry digest"}
	}
	if in.RunningDigest == in.CandidateDigest {
		return Result{Decision: DecisionCurrent, Reason: "same digest"}
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	// Unknown age fails closed. Some builders (ko, apko, bazel) omit "created";
	// the agent cannot verify such an image's age before pulling it, so it is
	// never pulled automatically and the reason says so (not an endless wait).
	if in.CandidateCreated.IsZero() {
		return Result{Decision: DecisionUnknown, Reason: "candidate image has no creation time; not eligible for automatic pull"}
	}
	young := in.CandidateFirstSeen.IsZero()
	if !young {
		since := in.CandidateCreated
		if in.CandidateFirstSeen.After(since) {
			since = in.CandidateFirstSeen
		}
		young = now.Sub(since) < youngWindow
	}
	if !young {
		return Result{Decision: DecisionEligible, Reason: "candidate age >= 48h"}
	}

	// Young candidate: wait unless a critical CVE on the running image is
	// verified fixed in the candidate.
	if in.Lookup == nil {
		return Result{Decision: DecisionWait, Reason: "candidate younger than 48h"}
	}
	running, err := in.Lookup.RunningFindings(in.OrgID, in.RunningImageID)
	if err != nil {
		return Result{Decision: DecisionWait, Reason: "candidate younger than 48h (findings unavailable)"}
	}
	crit := criticalIDs(running)
	if len(crit) == 0 {
		return Result{Decision: DecisionWait, Reason: "candidate younger than 48h"}
	}
	cand, ok, err := in.Lookup.CandidateFindings(in.OrgID, in.CandidateDigest)
	if err != nil {
		return Result{Decision: DecisionWait, Reason: "candidate younger than 48h (candidate findings error)"}
	}
	if !ok {
		return Result{
			Decision:           DecisionWait,
			Reason:             "candidate younger than 48h; critical fix check pending scan",
			NeedsCandidateScan: true,
		}
	}
	candSet := make(map[string]bool, len(cand))
	for _, f := range cand {
		candSet[f.VulnID] = true
	}
	for id := range crit {
		if !candSet[id] {
			// CVE present in running, absent in candidate → fixed.
			return Result{Decision: DecisionEligibleCriticalFix, Reason: "critical CVE fixed in candidate: " + id}
		}
	}
	return Result{Decision: DecisionWait, Reason: "candidate younger than 48h; no critical fix verified"}
}

func criticalIDs(fs []Finding) map[string]bool {
	out := make(map[string]bool)
	for _, f := range fs {
		if f.Severity == "critical" && f.VulnID != "" {
			out[f.VulnID] = true
		}
	}
	return out
}

func reasonOr(err, fallback string) string {
	if err != "" {
		return err
	}
	return fallback
}

// InWindow reports whether now (UTC, minute precision) lies in window.
// Empty window is always open. "HH:MM-HH:MM" uses two digits; both ends
// are inclusive. A start after the end wraps midnight. Equal ends and a
// malformed window are errors.
func InWindow(window string, now time.Time) (bool, error) {
	if window == "" {
		return true, nil
	}
	start, end, err := parseWindow(window)
	if err != nil {
		return false, err
	}
	if start == end {
		return false, fmt.Errorf("window start and end are the same")
	}
	now = now.UTC()
	cur := now.Hour()*60 + now.Minute()
	if start < end {
		return cur >= start && cur <= end, nil
	}
	return cur >= start || cur <= end, nil
}

func parseWindow(window string) (start, end int, err error) {
	if len(window) != 11 || window[2] != ':' || window[5] != '-' || window[8] != ':' {
		return 0, 0, fmt.Errorf("window is malformed")
	}
	sh, sm := twoDigits(window[0:2]), twoDigits(window[3:5])
	eh, em := twoDigits(window[6:8]), twoDigits(window[9:11])
	if sh < 0 || sm < 0 || eh < 0 || em < 0 {
		return 0, 0, fmt.Errorf("window is malformed")
	}
	if sh > 23 || eh > 23 || sm > 59 || em > 59 {
		return 0, 0, fmt.Errorf("window is malformed")
	}
	return sh*60 + sm, eh*60 + em, nil
}

func twoDigits(s string) int {
	if len(s) != 2 || s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' {
		return -1
	}
	return int(s[0]-'0')*10 + int(s[1]-'0')
}

// PatchOnly reports whether candidate is a higher patch of running: both
// X.Y.Z with an optional leading v, the same major and minor, a higher
// patch, and the same suffix. Leading zeros, a missing parse, or an equal
// or lower patch are false.
func PatchOnly(running, candidate string) bool {
	rMaj, rMin, rPat, rSuf, ok := parseImageVersion(running)
	if !ok {
		return false
	}
	cMaj, cMin, cPat, cSuf, ok := parseImageVersion(candidate)
	if !ok {
		return false
	}
	return rMaj == cMaj && rMin == cMin && cPat > rPat && rSuf == cSuf
}

func parseImageVersion(s string) (maj, min, pat uint64, suffix string, ok bool) {
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return 0, 0, 0, "", false
	}
	maj, rest, ok := cutVersionPart(s)
	if !ok || rest == "" || rest[0] != '.' {
		return 0, 0, 0, "", false
	}
	min, rest, ok = cutVersionPart(rest[1:])
	if !ok || rest == "" || rest[0] != '.' {
		return 0, 0, 0, "", false
	}
	pat, suffix, ok = cutVersionPart(rest[1:])
	if !ok {
		return 0, 0, 0, "", false
	}
	if suffix != "" && suffix[0] != '-' && suffix[0] != '+' {
		return 0, 0, 0, "", false
	}
	return maj, min, pat, suffix, true
}

func cutVersionPart(s string) (uint64, string, bool) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return 0, "", false
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	part := s[:i]
	if len(part) > 1 && part[0] == '0' {
		return 0, "", false
	}
	n, err := strconv.ParseUint(part, 10, 64)
	if err != nil {
		return 0, "", false
	}
	return n, s[i:], true
}

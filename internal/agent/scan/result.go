package scan

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// Status values for an inventory run (proto SbomReport.status).
const (
	StatusOK          = "ok"
	StatusFailed      = "failed"
	StatusTimeout     = "timeout"
	StatusOOM         = "oom"
	StatusUnsupported = "unsupported"
)

// Trigger values for SbomReport.trigger.
const (
	TriggerStart     = "start"
	TriggerDeploy    = "deploy"
	TriggerDaily     = "daily"
	TriggerForced    = "forced"
	TriggerCandidate = "candidate"
)

// HelperDocument mirrors the helper's JSON (one document in memory).
type HelperDocument struct {
	ToolVersion     string       `json:"toolVersion"`
	ImageID         string       `json:"imageId"`
	Distro          HelperDistro `json:"distro"`
	Packages        []HelperPkg  `json:"packages"`
	UnreadableCount int          `json:"unreadableCount"`
	UnreadableFiles []string     `json:"unreadableFiles"`
	PeakRSSBytes    int64        `json:"peakRssBytes"`
	StartedMs       int64        `json:"startedMs"`
	FinishedMs      int64        `json:"finishedMs"`
}

// HelperDistro is the helper distro object.
type HelperDistro struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	IDLike  string `json:"idLike"`
}

// HelperPkg is one helper package row.
type HelperPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
	PURL    string `json:"purl"`
}

// LaunchResult is the classified outcome of one helper invocation.
type LaunchResult struct {
	Status      string
	Error       string
	Limited     bool // false when cgroup was unavailable (setrlimit fallback)
	Doc         *HelperDocument
	PeakMemory  int64 // from cgroup memory.peak when available, else doc
	RawTooLarge bool
}

const maxHelperOutput = 8 << 20
const maxErrorLen = 512

func parseHelperJSON(raw []byte) (*HelperDocument, error) {
	var doc HelperDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// clipError bounds a scan failure reason to maxErrorLen bytes.
// Messages that fit are returned unchanged (after trimming). Longer messages
// keep the leading third and the trailing two thirds, joined by " ... ",
// so a cause such as "no space left on device" at the end survives.
// Cuts fall on rune boundaries; the result is never longer than maxErrorLen.
func clipError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxErrorLen {
		return s
	}
	const sep = " ... "
	if maxErrorLen <= len(sep) {
		return prefixBytes(s, maxErrorLen)
	}
	budget := maxErrorLen - len(sep)
	headBudget := budget / 3
	tailBudget := budget - headBudget
	return prefixBytes(s, headBudget) + sep + suffixBytes(s, tailBudget)
}

// prefixBytes returns the longest prefix of s with at most n bytes that ends
// on a rune boundary.
func prefixBytes(s string, n int) string {
	if n <= 0 || s == "" {
		return ""
	}
	i := 0
	for i < len(s) {
		_, size := utf8.DecodeRuneInString(s[i:])
		if size <= 0 || i+size > n {
			break
		}
		i += size
	}
	return s[:i]
}

// suffixBytes returns the longest suffix of s with at most n bytes that
// starts on a rune boundary.
func suffixBytes(s string, n int) string {
	if n <= 0 || s == "" {
		return ""
	}
	i := len(s)
	got := 0
	for i > 0 && got < n {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		if size <= 0 || got+size > n {
			break
		}
		i -= size
		got += size
	}
	return s[i:]
}

func appendLimitedFalse(toolVersion string) string {
	if toolVersion == "" {
		return "limited=false"
	}
	if strings.Contains(toolVersion, "limited=false") {
		return toolVersion
	}
	return toolVersion + ";limited=false"
}

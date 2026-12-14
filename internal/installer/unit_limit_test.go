package installer

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Proxy unit ownership: Group=haetae-agent so RuntimeDirectory is traversable by
// the agent; docker is only SupplementaryGroups (ADR 0003). Assert inside the
// written [Service] section only (not surrounding shell comments).
func TestProxyUnitGroupIsAgentNotDocker(t *testing.T) {
	src, err := os.ReadFile("agent-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	start := strings.Index(text, "write_proxy_unit()")
	if start < 0 {
		t.Fatal("write_proxy_unit not found")
	}
	end := strings.Index(text[start:], "\nwait_agent_active()")
	if end < 0 {
		t.Fatal("end of write_proxy_unit not found")
	}
	fn := text[start : start+end]
	svcStart := strings.Index(fn, "[Service]\n")
	if svcStart < 0 {
		t.Fatal("[Service] section not found in write_proxy_unit")
	}
	svc := fn[svcStart:]
	if i := strings.Index(svc, "\n[Install]"); i >= 0 {
		svc = svc[:i]
	}
	want := []string{
		"User=haetae-dockerproxy",
		"Group=haetae-agent",
		"SupplementaryGroups=docker",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"RestrictAddressFamilies=AF_UNIX",
		"CapabilityBoundingSet=",
		"MemoryMax=64M",
		"RuntimeDirectory=haetae",
		"RuntimeDirectoryMode=0750",
		"Restart=always",
	}
	for _, line := range want {
		if !strings.Contains(svc, line) {
			t.Errorf("proxy [Service] missing %q", line)
		}
	}
	if strings.Contains(svc, "Group=docker") {
		t.Error("proxy [Service] must not use Group=docker (RuntimeDirectory would exclude the agent)")
	}
	if strings.Contains(svc, "SupplementaryGroups=haetae-agent") {
		t.Error("proxy [Service] must not use SupplementaryGroups=haetae-agent (Group= is primary)")
	}
}

// The agent's unit must allow the inventory helper's 256 MB cap plus the page
// cache that reading image layers charges to the same cgroup. A 400 MB limit
// let the kernel kill the agent whenever a large image was scanned.
func TestUnitMemoryMaxLeavesHeadroomForHelper(t *testing.T) {
	src, err := os.ReadFile("agent-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	// The proxy unit also sets MemoryMax=64M; assert the agent's 1G limit.
	matches := regexp.MustCompile(`(?m)^MemoryMax=(\d+)([MG])$`).FindAllSubmatch(src, -1)
	if len(matches) == 0 {
		t.Fatal("agent-install.sh has no MemoryMax=<n>M|G line")
	}
	var n int
	foundAgent := false
	for _, m := range matches {
		v, _ := strconv.Atoi(string(m[1]))
		if strings.EqualFold(string(m[2]), "G") {
			v *= 1024
		}
		if v >= 1024 {
			n = v
			foundAgent = true
			break
		}
	}
	if !foundAgent {
		t.Fatal("agent-install.sh has no agent-sized MemoryMax (expected >= 1G)")
	}
	helperCapMB := defaultHelperCapMB(t)
	const minHeadroomMB = 768
	if n < helperCapMB+minHeadroomMB {
		t.Fatalf("MemoryMax=%dM leaves less than %dM above the helper cap (%dM)", n, minHeadroomMB, helperCapMB)
	}
}

// defaultHelperCapMB reads the helper's default cap from the launcher, so the
// test follows the real value instead of a copy of it.
func defaultHelperCapMB(t *testing.T) int {
	t.Helper()
	src, err := os.ReadFile("../agent/scan/launcher.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`defaultMemBytes\s*=\s*(\d+)\s*<<\s*20`).FindSubmatch(src)
	if m == nil {
		t.Fatal("defaultMemBytes in launcher.go is not of the form N << 20")
	}
	mb, _ := strconv.Atoi(string(m[1]))
	return mb
}

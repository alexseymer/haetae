package changes

import (
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var (
	t0 = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Hour)
)

func cont(name, stack, image, imageID, state string) Container {
	return Container{Name: name, Stack: stack, Image: image, ImageID: imageID, State: state}
}

func snap(at time.Time, disk float64, findings []string, cs ...Container) Snapshot {
	return Snapshot{Version: 1, TakenAt: at, Containers: cs, DiskUsedPct: disk, Findings: findings}
}

func TestCompute(t *testing.T) {
	base := cont("web", "shop", "nginx:1.27", "sha256:a", "running")
	tests := []struct {
		name    string
		prev    Snapshot
		cur     Snapshot
		deploys []DeployWindow
		want    []Change
	}{
		{
			name: "nothing changed",
			prev: snap(t0, -1, nil, base),
			cur:  snap(t1, -1, nil, base),
		},
		{
			name: "first run has no previous snapshot",
			prev: Snapshot{},
			cur:  snap(t1, 80, []string{"CVE-1|sha256:a"}, base),
		},
		{
			name: "container new",
			prev: snap(t0, -1, nil),
			cur:  snap(t1, -1, nil, base),
			want: []Change{{Kind: "container_new", Stack: "shop", Container: "web", Detail: "new, image nginx:1.27"}},
		},
		{
			name: "container gone",
			prev: snap(t0, -1, nil, base),
			cur:  snap(t1, -1, nil),
			want: []Change{{Kind: "container_gone", Stack: "shop", Container: "web", Detail: "gone"}},
		},
		{
			name: "image changed with the same reference",
			prev: snap(t0, -1, nil, base),
			cur:  snap(t1, -1, nil, cont("web", "shop", "nginx:1.27", "sha256:b", "running")),
			want: []Change{{Kind: "image_changed", Stack: "shop", Container: "web", Detail: "image nginx:1.27 replaced"}},
		},
		{
			name: "image reference changed",
			prev: snap(t0, -1, nil, base),
			cur:  snap(t1, -1, nil, cont("web", "shop", "nginx:1.28", "sha256:b", "running")),
			want: []Change{{Kind: "image_ref_changed", Stack: "shop", Container: "web", Detail: "image nginx:1.27 → nginx:1.28"}},
		},
		{
			name: "state changed between stable states",
			prev: snap(t0, -1, nil, base),
			cur:  snap(t1, -1, nil, cont("web", "shop", "nginx:1.27", "sha256:a", "exited")),
			want: []Change{{Kind: "state_changed", Stack: "shop", Container: "web", Detail: "state running → exited"}},
		},
		{
			name: "restarting counts as running",
			prev: snap(t0, -1, nil, base),
			cur:  snap(t1, -1, nil, cont("web", "shop", "nginx:1.27", "sha256:a", "restarting")),
		},
		{
			name: "running to restarting and back is no change",
			prev: snap(t0, -1, nil, cont("web", "shop", "nginx:1.27", "sha256:a", "restarting")),
			cur:  snap(t1, -1, nil, cont("web", "shop", "nginx:1.27", "sha256:a", "running")),
		},
		{
			name: "replaced container with the same name and image id",
			prev: snap(t0, -1, nil, base),
			cur:  snap(t1, -1, nil, cont("web", "shop", "nginx:1.27", "sha256:a", "running")),
		},
		{
			name: "published port on all interfaces",
			prev: snap(t0, -1, nil, base),
			cur: snap(t1, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", Ports: []Port{{HostIP: "0.0.0.0", HostPort: 5432, Proto: "tcp"}}}),
			want: []Change{{Kind: "port_published", Stack: "shop", Container: "web", Detail: "port 5432/tcp now public"}},
		},
		{
			name: "published port on one address",
			prev: snap(t0, -1, nil, base),
			cur: snap(t1, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", Ports: []Port{{HostIP: "127.0.0.1", HostPort: 5432, Proto: "tcp"}}}),
			want: []Change{{Kind: "port_published", Stack: "shop", Container: "web", Detail: "port 5432/tcp on 127.0.0.1"}},
		},
		{
			name: "port removed",
			prev: snap(t0, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", Ports: []Port{{HostPort: 443, Proto: "tcp"}}}),
			cur:  snap(t1, -1, nil, base),
			want: []Change{{Kind: "port_removed", Stack: "shop", Container: "web", Detail: "port 443/tcp no longer published"}},
		},
		{
			name: "empty and all-interfaces address are the same port",
			prev: snap(t0, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", Ports: []Port{{HostIP: "", HostPort: 80, Proto: "tcp"}}}),
			cur: snap(t1, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", Ports: []Port{{HostIP: "::", HostPort: 80, Proto: "tcp"}}}),
		},
		{
			name: "disk crosses a 10 percent step",
			prev: snap(t0, 62, nil),
			cur:  snap(t1, 75, nil),
			want: []Change{{Kind: "disk_step", Detail: "disk 62% → 75%"}},
		},
		{
			name: "disk unknown is no step",
			prev: snap(t0, -1, nil),
			cur:  snap(t1, 75, nil),
		},
		{
			name: "new and fixed findings",
			prev: snap(t0, -1, []string{"CVE-1|sha256:a"}),
			cur:  snap(t1, -1, []string{"CVE-2|sha256:a"}),
			want: []Change{
				{Kind: "finding_fixed", Detail: "CVE-1"},
				{Kind: "finding_new", Detail: "CVE-2"},
			},
		},
		{
			name: "privileged added",
			prev: snap(t0, -1, nil, base),
			cur: snap(t1, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", Privileged: true}),
			want: []Change{{Kind: "privileged_added", Stack: "shop", Container: "web", Detail: "privileged"}},
		},
		{
			name: "privileged removed is no change",
			prev: snap(t0, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", Privileged: true}),
			cur: snap(t1, -1, nil, base),
		},
		{
			name: "docker socket added",
			prev: snap(t0, -1, nil, base),
			cur: snap(t1, -1, nil, Container{Name: "web", Stack: "shop", Image: "nginx:1.27", ImageID: "sha256:a",
				State: "running", DockerSocket: true}),
			want: []Change{{Kind: "docker_socket_added", Stack: "shop", Container: "web", Detail: "docker socket mounted"}},
		},
		{
			name:    "change inside a deploy window is deployed",
			prev:    snap(t0, -1, nil, base),
			cur:     snap(t1, -1, nil, cont("web", "shop", "nginx:1.28", "sha256:b", "running")),
			deploys: []DeployWindow{{Stack: "shop", From: t0.Add(10 * time.Minute), To: t0.Add(20 * time.Minute)}},
			want:    []Change{{Kind: "image_ref_changed", Stack: "shop", Container: "web", Detail: "image nginx:1.27 → nginx:1.28", Deployed: true}},
		},
		{
			name:    "change outside the deploy window is not deployed",
			prev:    snap(t0, -1, nil, base),
			cur:     snap(t1, -1, nil, cont("web", "shop", "nginx:1.28", "sha256:b", "running")),
			deploys: []DeployWindow{{Stack: "other", From: t0.Add(10 * time.Minute), To: t0.Add(20 * time.Minute)}},
			want:    []Change{{Kind: "image_ref_changed", Stack: "shop", Container: "web", Detail: "image nginx:1.27 → nginx:1.28"}},
		},
		{
			name:    "deploy window before the previous snapshot does not count",
			prev:    snap(t0, -1, nil, base),
			cur:     snap(t1, -1, nil, cont("web", "shop", "nginx:1.28", "sha256:b", "running")),
			deploys: []DeployWindow{{Stack: "shop", From: t0.Add(-2 * time.Hour), To: t0}},
			want:    []Change{{Kind: "image_ref_changed", Stack: "shop", Container: "web", Detail: "image nginx:1.27 → nginx:1.28"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Compute(tt.prev, tt.cur, tt.deploys)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Compute() =\n%#v\nwant\n%#v", got, tt.want)
			}
		})
	}
}

func TestSummaryLimits(t *testing.T) {
	var cs []Change
	for i := 0; i < 40; i++ {
		cs = append(cs, Change{Kind: "disk_step", Detail: "disk 62% → 75%"})
	}
	got := Summary("höst-ünïcode", cs, 120)
	if n := utf8.RuneCountInString(got); n > 120 {
		t.Fatalf("Summary has %d runes, want at most 120", n)
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("Summary %q does not end with an ellipsis", got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("Summary %q is not valid UTF-8", got)
	}
}

func TestSummary(t *testing.T) {
	if got := Summary("h1", nil, 120); got != "" {
		t.Fatalf("Summary of no changes = %q, want empty", got)
	}
	cs := []Change{
		{Kind: "container_new", Container: "web", Detail: "new, image nginx:1.28", Deployed: true},
		{Kind: "disk_step", Detail: "disk 62% → 75%"},
	}
	if got, want := Summary("h1", cs, 120), "2 changes on h1: disk 62% → 75%"; got != want {
		t.Fatalf("Summary = %q, want %q", got, want)
	}
	deployed := []Change{{Kind: "image_ref_changed", Deployed: true}}
	if got, want := Summary("h1", deployed, 120), "1 change on h1, all from deploys"; got != want {
		t.Fatalf("Summary = %q, want %q", got, want)
	}
}

func TestTextGolden(t *testing.T) {
	cs := []Change{
		{Kind: "state_changed", Stack: "shop", Container: "web", Detail: "state running → exited", Deployed: true},
		{Kind: "disk_step", Detail: "disk 62% → 75%"},
		{Kind: "privileged_added", Container: "db", Detail: "privileged"},
	}
	want := "shop/web: state running → exited (deployed)\n" +
		"disk 62% → 75%\n" +
		"db: privileged"
	if got := Text(cs); got != want {
		t.Fatalf("Text() =\n%s\nwant\n%s", got, want)
	}
	if got := Text(nil); got != "" {
		t.Fatalf("Text(nil) = %q, want empty", got)
	}
}

func withDrift(c Container, drift string) Container {
	c.Drift = drift
	return c
}

func TestTagChanged(t *testing.T) {
	web := func(image, drift string) Container {
		c := cont("web", "shop", image, "sha256:a", "running")
		return withDrift(c, drift)
	}
	tests := []struct {
		name string
		prev Container
		cur  Container
		want []Change
	}{
		{
			name: "same to changed gives one tag_changed",
			prev: web("nginx:1.27", "same"),
			cur:  web("nginx:1.27", "changed"),
			want: []Change{{Kind: KindTagChanged, Stack: "shop", Container: "web",
				Detail: "tag nginx:1.27 now points to another image"}},
		},
		{
			name: "changed to changed gives none",
			prev: web("nginx:1.27", "changed"),
			cur:  web("nginx:1.27", "changed"),
		},
		{
			name: "same to tag_gone says the tag no longer exists",
			prev: web("nginx:1.27", "same"),
			cur:  web("nginx:1.27", "tag_gone"),
			want: []Change{{Kind: KindTagChanged, Stack: "shop", Container: "web",
				Detail: "tag nginx:1.27 no longer exists"}},
		},
		{
			name: "unknown to same gives none",
			prev: web("nginx:1.27", "unknown"),
			cur:  web("nginx:1.27", "same"),
		},
		{
			name: "pinned semver tag gets the pinned suffix",
			prev: web("app:1.2.3", "same"),
			cur:  web("app:1.2.3", "changed"),
			want: []Change{{Kind: KindTagChanged, Stack: "shop", Container: "web",
				Detail: "tag app:1.2.3 now points to another image (pinned version)"}},
		},
		{
			name: "latest gets no pinned suffix",
			prev: web("app:latest", "same"),
			cur:  web("app:latest", "changed"),
			want: []Change{{Kind: KindTagChanged, Stack: "shop", Container: "web",
				Detail: "tag app:latest now points to another image"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prev := snap(t0, -1, nil, tt.prev)
			cur := snap(t1, -1, nil, tt.cur)
			got := Compute(prev, cur, nil)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Compute() =\n%#v\nwant\n%#v", got, tt.want)
			}
		})
	}
}

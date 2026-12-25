package inventory_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexseymer/haetae/internal/inventory"
)

func TestCatalogAPKFixture(t *testing.T) {
	t.Setenv("HAETAE_INVENTORY_TEST", "1")
	dir := filepath.Join("testdata", "apk")
	out := filepath.Join(t.TempDir(), "out.json")
	temp := filepath.Join(t.TempDir(), "work")
	code := inventory.Run(context.Background(), temp, inventory.Options{
		SourceDir: "dir:" + dir,
		Out:       out,
	})
	if code != inventory.ExitOK {
		t.Fatalf("exit %d", code)
	}
	doc := readDoc(t, out)
	if doc.Distro.Name != "alpine" {
		t.Fatalf("distro name = %q", doc.Distro.Name)
	}
	found := map[string]string{}
	for _, p := range doc.Packages {
		found[p.Name] = p.Version
	}
	if found["musl"] == "" || found["busybox"] == "" {
		t.Fatalf("packages = %#v, want musl and busybox", found)
	}
}

func TestCatalogDPKGFixture(t *testing.T) {
	t.Setenv("HAETAE_INVENTORY_TEST", "1")
	dir := filepath.Join("testdata", "dpkg")
	out := filepath.Join(t.TempDir(), "out.json")
	temp := filepath.Join(t.TempDir(), "work")
	code := inventory.Run(context.Background(), temp, inventory.Options{
		SourceDir: "dir:" + dir,
		Out:       out,
	})
	if code != inventory.ExitOK {
		t.Fatalf("exit %d", code)
	}
	doc := readDoc(t, out)
	if doc.Distro.Name != "debian" {
		t.Fatalf("distro name = %q", doc.Distro.Name)
	}
	found := false
	for _, p := range doc.Packages {
		if p.Name == "libc6" && p.Version != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("packages = %#v, want libc6", doc.Packages)
	}
}

func TestSourceRequiresTestEnv(t *testing.T) {
	t.Setenv("HAETAE_INVENTORY_TEST", "")
	code := inventory.Run(context.Background(), t.TempDir(), inventory.Options{
		SourceDir: "dir:" + t.TempDir(),
		Out:       filepath.Join(t.TempDir(), "out.json"),
	})
	if code != inventory.ExitError {
		t.Fatalf("exit %d, want %d", code, inventory.ExitError)
	}
}

func readDoc(t *testing.T, path string) inventory.Document {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	var doc inventory.Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("json: %v\n%s", err, raw)
	}
	return doc
}

// catalogDir runs the helper on a directory with the given files.
func catalogDir(t *testing.T, files map[string]string) (code int, out string) {
	t.Helper()
	t.Setenv("HAETAE_INVENTORY_TEST", "1")
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out = filepath.Join(t.TempDir(), "out.json")
	return inventory.Run(context.Background(), filepath.Join(t.TempDir(), "work"), inventory.Options{
		SourceDir: "dir:" + dir, Out: out,
	}), out
}

const (
	alpineRelease = "ID=alpine\nVERSION_ID=3.20.0\n"
	debianRelease = "ID=debian\nVERSION_ID=12\n"
	apkInstalled  = "P:musl\nV:1.2.5-r0\nA:x86_64\n\nP:busybox\nV:1.36.1-r0\nA:x86_64\n\n"
	lockfile      = `{"name":"a","version":"1.0.0","lockfileVersion":2,"packages":{"node_modules/lodash":{"version":"4.17.11"}}}`
)

// minimalELF is a valid 64-bit x86 ELF header without sections or segments.
const minimalELF = "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00" +
	"\x02\x00\x3e\x00\x01\x00\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00" +
	"\x00\x00\x00\x00\x00\x00\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00" +
	"\x00\x00\x00\x00\x40\x00\x38\x00\x00\x00\x40\x00\x00\x00\x00\x00"

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = old }()
	fn()
	_ = f.Close()
	raw, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestUnreadableFilesAreReported(t *testing.T) {
	code, out := catalogDir(t, map[string]string{
		"etc/os-release":        alpineRelease,
		"lib/apk/db/installed":  apkInstalled,
		"app/package-lock.json": lockfile[:60],
	})
	if code != inventory.ExitOK {
		t.Fatalf("exit %d, want ok: the other packages are known", code)
	}
	doc := readDoc(t, out)
	if doc.UnreadableCount != 1 || !slices.Equal(doc.UnreadableFiles, []string{"/app/package-lock.json"}) {
		t.Fatalf("unreadable = %d %q, want the lockfile", doc.UnreadableCount, doc.UnreadableFiles)
	}
	if len(doc.Packages) != 2 {
		t.Fatalf("packages = %#v, want musl and busybox", doc.Packages)
	}
}

// The parsers of these files skip what they do not understand, so damage looks
// like an empty file to Syft.
func TestDamagedLineLockfilesAreReported(t *testing.T) {
	code, out := catalogDir(t, map[string]string{
		"etc/os-release":       alpineRelease,
		"lib/apk/db/installed": apkInstalled,
		"web/yarn.lock":        "# yarn lockfile v1\n\n  version \"4.17",
		"berry/yarn.lock":      "__metadata:\n  version: 8\n  cacheKey: [unterminated\n",
		"rb/Gemfile.lock":      "GEM\n  remote: https://rubygems.org/\n  spe",
		"rb/Gemfile.next.lock": "GEM\n  remote: https://rubygems.org/\n  spe",
	})
	if code != inventory.ExitOK {
		t.Fatalf("exit %d", code)
	}
	if doc := readDoc(t, out); !slices.Equal(doc.UnreadableFiles, []string{
		"/berry/yarn.lock", "/rb/Gemfile.lock", "/rb/Gemfile.next.lock", "/web/yarn.lock",
	}) {
		t.Fatalf("unreadable %q", doc.UnreadableFiles)
	}
}

func TestUnreadableListIsCapped(t *testing.T) {
	files := map[string]string{"etc/os-release": alpineRelease, "lib/apk/db/installed": apkInstalled}
	n := inventory.MaxUnreadableFiles + 5
	for i := range n {
		files[fmt.Sprintf("app%02d/package-lock.json", i)] = lockfile[:60]
	}
	code, out := catalogDir(t, files)
	if code != inventory.ExitOK {
		t.Fatalf("exit %d", code)
	}
	doc := readDoc(t, out)
	if doc.UnreadableCount != n || len(doc.UnreadableFiles) != inventory.MaxUnreadableFiles {
		t.Fatalf("count %d, listed %d; want %d and %d", doc.UnreadableCount, len(doc.UnreadableFiles), n, inventory.MaxUnreadableFiles)
	}
}

// Syft lists files without a usable package as unknown too.
func TestReadableFilesReportNothing(t *testing.T) {
	code, out := catalogDir(t, map[string]string{
		"etc/os-release":        alpineRelease,
		"lib/apk/db/installed":  apkInstalled,
		"app/package-lock.json": lockfile,
		"app/data.tar.gz":       "not cataloged",
		"py/requirements.txt":   "flake8\n",
		"php/composer.lock":     `{"packages":[],"packages-dev":[]}`,
		"web/yarn.lock":         "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n\n",
		// Syft leaves out development dependencies, for which it reads /package.json.
		"package.json":     `{"name":"a","version":"1.0.0","devDependencies":{"lodash":"^4.17.21"}}`,
		"yarn.lock":        "# yarn lockfile v1\n\n\nlodash@^4.17.21:\n  version \"4.17.21\"\n",
		"prod/yarn.lock":   "# yarn lockfile v1\n\n\nms@^2.1.3:\n  version \"2.1.3\"\n",
		"berry/yarn.lock":  "# generated\n\n__metadata:\n  version: 8\n  cacheKey: 10\n",
		"rb/Gemfile.lock":  "",
		"rb2/Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n",
		"usr/bin/tool":     minimalELF,
	})
	if code != inventory.ExitOK {
		t.Fatalf("exit %d", code)
	}
	if doc := readDoc(t, out); doc.UnreadableCount != 0 || len(doc.Packages) != 5 {
		t.Fatalf("unreadable %q, packages %#v", doc.UnreadableFiles, doc.Packages)
	}
}

func TestDamagedOSPackageDBFails(t *testing.T) {
	entry := "Package: netbase\nStatus: install ok installed\nArchitecture: all\nVersion: 6.4\n"
	cases := map[string]map[string]string{
		// Both keep at least one package, so "no OS packages" does not catch them.
		"apk": {"etc/os-release": alpineRelease, "lib/apk/db/installed": "P:musl\nV:1.2.5-r0\n\nP:busybox\nBROKENLINE\n"},
		"distroless dpkg": {
			"etc/os-release": debianRelease, "var/lib/dpkg/status.d/netbase": entry,
			"var/lib/dpkg/status.d/tzdata": " no key before this line\n",
		},
		"rpm": {"etc/os-release": "ID=fedora\nVERSION_ID=42\n", "usr/lib/sysimage/rpm/rpmdb.sqlite": "not a database"},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			var code int
			msg := captureStderr(t, func() { code, _ = catalogDir(t, files) })
			if code != inventory.ExitError || !strings.Contains(msg, "OS package database could not be read fully") {
				t.Fatalf("exit %d, message %q", code, msg)
			}
		})
	}
}

// Distroless images keep "<package>.md5sums" next to the entries; Syft cannot
// read those as packages. That must not fail the scan of every such image.
func TestDistrolessChecksumsAreIgnored(t *testing.T) {
	code, out := catalogDir(t, map[string]string{
		"etc/os-release":                        debianRelease,
		"var/lib/dpkg/status.d/netbase":         "Package: netbase\nStatus: install ok installed\nArchitecture: all\nVersion: 6.4\n",
		"var/lib/dpkg/status.d/netbase.md5sums": "d41d8cd98f00b204e9800998ecf8427e  etc/protocols\n",
	})
	if code != inventory.ExitOK {
		t.Fatalf("exit %d, want ok", code)
	}
	if doc := readDoc(t, out); doc.UnreadableCount != 0 || len(doc.Packages) != 1 {
		t.Fatalf("unreadable %q, packages %#v", doc.UnreadableFiles, doc.Packages)
	}
}

// A package database deeper in the tree is not the image's own.
func TestNestedPackageDBIsReportedOnly(t *testing.T) {
	code, out := catalogDir(t, map[string]string{
		"etc/os-release":                  alpineRelease,
		"lib/apk/db/installed":            apkInstalled,
		"srv/chroot/lib/apk/db/installed": "P:zlib\nBROKENLINE\n",
	})
	if code != inventory.ExitOK {
		t.Fatalf("exit %d, want ok", code)
	}
	if doc := readDoc(t, out); !slices.Equal(doc.UnreadableFiles, []string{"/srv/chroot/lib/apk/db/installed"}) {
		t.Fatalf("unreadable %q", doc.UnreadableFiles)
	}
}

// Package syftsource is the only place Syft is imported. The resident agent
// must never link this package (see the agent dependency-graph test).
package syftsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"

	// Registers the SQLite driver used by Syft's RPM DB cataloger.
	_ "modernc.org/sqlite"
)

// ErrUnsupported means Syft could not open or read the image.
var ErrUnsupported = fmt.Errorf("unsupported image")

// Result is a cataloged inventory ready for JSON encoding.
type Result struct {
	ToolVersion string
	ImageID     string
	DistroName  string
	DistroVer   string
	DistroLike  string
	Packages    []Pkg
	// Unreadable are the paths of files that Syft could not read, or not
	// fully: packages listed there can be missing from Packages. Sorted.
	Unreadable []string
}

// Pkg is one discovered package.
type Pkg struct {
	Name    string
	Version string
	Type    string
	PURL    string
}

// SourceKind selects how the input is resolved.
type SourceKind int

const (
	SourceDocker SourceKind = iota
	SourceRegistry
	SourceDir // tests only
)

// Catalog runs Syft against input with a tight cataloger set and no file
// cataloging. tempDir is used as TMPDIR for Syft's scratch files.
func Catalog(ctx context.Context, kind SourceKind, input, dockerSocket, tempDir string) (*Result, error) {
	if tempDir != "" {
		prev, had := setEnv("TMPDIR", tempDir)
		defer restoreEnv("TMPDIR", prev, had)
	}
	if dockerSocket != "" && kind == SourceDocker {
		host := dockerSocket
		if !strings.HasPrefix(host, "unix://") && !strings.HasPrefix(host, "tcp://") {
			host = "unix://" + host
		}
		prev, had := setEnv("DOCKER_HOST", host)
		defer restoreEnv("DOCKER_HOST", prev, had)
	}

	srcCfg := syft.DefaultGetSourceConfig()
	switch kind {
	case SourceDocker:
		srcCfg = srcCfg.WithSources("docker")
	case SourceRegistry:
		srcCfg = srcCfg.WithSources("registry")
		// Loopback registries (Docker insecure 127.0.0.0/8) speak HTTP.
		if registryIsLoopback(input) {
			srcCfg = srcCfg.WithRegistryOptions(&image.RegistryOptions{InsecureUseHTTP: true})
		}
	case SourceDir:
		srcCfg = srcCfg.WithSources("dir")
	default:
		return nil, fmt.Errorf("%w: unknown source kind", ErrUnsupported)
	}

	src, err := syft.GetSource(ctx, input, srcCfg)
	if err != nil {
		return nil, classifySourceErr(err)
	}
	defer func() { _ = src.Close() }()

	cfg := syft.DefaultCreateSBOMConfig().
		WithoutFiles(). // no file/digest cataloging
		WithLicenseConfig(cataloging.LicenseConfig{IncludeContent: cataloging.LicenseContentExcludeAll}).
		WithRelationshipsConfig(cataloging.RelationshipsConfig{}). // skip file-ownership walks
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults(
			// OS packages + selected language ecosystems only (no secrets/binary/etc.).
			"dpkg", "apk", "rpm",
			"javascript", "python", "go", "java", "ruby", "php", "rust",
		).WithRemovals("file")).
		WithParallelism(1).
		// The defaults drop a read error once the file gave at least one package,
		// which hides a half-read package database.
		WithUnknownsConfig(cataloging.UnknownsConfig{}).
		WithTool("haetae-inventory", toolVersion())

	doc, err := syft.CreateSBOM(ctx, src, cfg)
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	res := fromSBOM(doc, src)
	res.Unreadable = unreadableFiles(doc, func(p string) bool { return lockfileDamaged(src, p) })
	if err := checkOSPackageDB(res.Unreadable); err != nil {
		return nil, err
	}
	if err := checkOSPackages(res); err != nil {
		return nil, err
	}
	return res, nil
}

// classifySourceErr marks only "no recognised source" as ErrUnsupported.
// Docker socket failures, missing images, timeouts etc. stay generic failures.
func classifySourceErr(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("resolve source: %w", err)
	}
	if strings.Contains(err.Error(), "no source providers were able to resolve") {
		return fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	return fmt.Errorf("resolve source: %w", err)
}

// osPkgType maps a distro id (and id_like) to its package type, "" if unknown.
func osPkgType(ids ...string) string {
	for _, id := range ids {
		switch strings.ToLower(id) {
		case "debian", "ubuntu", "raspbian", "kali":
			return "deb"
		case "alpine", "wolfi", "chainguard":
			return "apk"
		case "rhel", "centos", "fedora", "rocky", "almalinux", "amzn", "ol",
			"opensuse", "suse", "sles", "opensuse-leap", "photon", "mariner", "azurelinux":
			return "rpm"
		}
	}
	return ""
}

// unreadableFiles returns the sorted paths Syft reported a read error for.
// damaged is asked about lockfiles whose parser cannot tell damage from "empty".
func unreadableFiles(doc *sbom.SBOM, damaged func(path string) bool) []string {
	var out []string
	for c, reasons := range doc.Artifacts.Unknowns {
		p := "/" + strings.TrimLeft(c.RealPath, "/")
		if slices.ContainsFunc(reasons, func(r string) bool { return isReadError(p, r, damaged) }) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// isReadError tells a file that could not be read from one that was read and
// holds nothing to match: Syft lists both. Without this, most images with npm
// inside would carry a note about a harmless file. A reason we do not know
// counts as a read error, so a new wording in Syft shows too much, not too little.
func isReadError(p, reason string, damaged func(path string) bool) bool {
	_, text, ok := strings.Cut(reason, ": ") // "<cataloger>: <text>"
	if !ok {
		return true
	}
	switch {
	case text == "unable to determine packages": // no package in the file
		// An entry of the OS package database is never empty. Distroless images
		// keep other files of a package next to its entry.
		if isOSPackageDB(p) {
			switch path.Ext(p) {
			case ".md5sums", ".list", ".conffiles":
				return false
			}
			return true
		}
		// These two parsers skip lines they do not understand. The others
		// (JSON, TOML, YAML) report damage with a reason of its own.
		return intactLockfileLine[path.Base(p)] != nil && damaged(p)
	case text == "no package identified in archive":
		return false
	case strings.HasPrefix(text, "unable to determine package version in requirements.txt line"): // not pinned
		return false
	case strings.HasPrefix(text, "unable to parse listing of installed files for RPM DB entry"):
		return false // the files of a package, not the package
	}
	return true
}

// intactLockfileLine matches, per lockfile whose parser skips lines it does
// not understand, a line that proves a file without packages was readable.
var intactLockfileLine = map[string]*regexp.Regexp{
	// Version 2+ is YAML and reports its own errors. In version 1, a complete
	// entry without a package is a development dependency, which Syft leaves out.
	"yarn.lock":         regexp.MustCompile(`^(__metadata:|  version "[^"]+")$`),
	"Gemfile.lock":      gemfileAfterGems,
	"Gemfile.next.lock": gemfileAfterGems,
}

// Bundler writes these sections after the gems.
var gemfileAfterGems = regexp.MustCompile(`^(PLATFORMS|DEPENDENCIES)$`)

// maxLockfileBytes bounds how much of a lockfile lockfileDamaged looks at.
const maxLockfileBytes = 64 << 10

// lockfileDamaged reports whether a lockfile that gave no package has content
// but no line that proves it was readable. A file that cannot be opened counts as damaged.
func lockfileDamaged(src source.Source, p string) bool {
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		return true
	}
	locs, err := resolver.FilesByPath(p)
	if err != nil || len(locs) == 0 {
		return true
	}
	r, err := resolver.FileContentsByLocation(locs[0])
	if err != nil {
		return true
	}
	defer r.Close() //nolint:errcheck // read only
	raw, err := io.ReadAll(io.LimitReader(r, maxLockfileBytes))
	if err != nil {
		return true
	}
	content := false
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimRight(line, " \t\r\n")
		if re := intactLockfileLine[path.Base(p)]; re != nil && re.MatchString(line) {
			return false
		}
		if line != "" && !strings.HasPrefix(line, "#") {
			content = true
		}
	}
	return content
}

// osPackageDBs are the package databases of the image's own OS. The same files
// deeper in the tree belong to something else, such as an unpacked chroot.
var osPackageDBs = []string{
	"/lib/apk/db/installed",
	"/usr/lib/apk/db/installed",
	"/var/lib/dpkg/status",
	"/var/lib/dpkg/status.d/*",
	"/usr/lib/dpkg/status",
	"/usr/lib/dpkg/status.d/*",
	"/var/lib/rpm/Packages",
	"/var/lib/rpm/Packages.db",
	"/var/lib/rpm/rpmdb.sqlite",
	"/usr/share/rpm/Packages",
	"/usr/share/rpm/Packages.db",
	"/usr/share/rpm/rpmdb.sqlite",
	"/usr/lib/sysimage/rpm/Packages",
	"/usr/lib/sysimage/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/var/lib/rpmmanifest/container-manifest-2", // distroless Azure Linux
}

func isOSPackageDB(p string) bool {
	return slices.ContainsFunc(osPackageDBs, func(db string) bool {
		ok, _ := path.Match(db, p)
		return ok
	})
}

// checkOSPackageDB fails a scan whose OS package database could not be read
// fully: the OS packages are most of what the scan is for.
func checkOSPackageDB(unreadable []string) error {
	if i := slices.IndexFunc(unreadable, isOSPackageDB); i >= 0 {
		return fmt.Errorf("OS package database could not be read fully: %s", unreadable[i])
	}
	return nil
}

// checkOSPackages fails a scan that detected a distro but found none of that
// distro's OS packages (e.g. unreadable package database). No distro
// (distroless/scratch) is fine.
func checkOSPackages(r *Result) error {
	if r.DistroName == "" {
		return nil
	}
	want := osPkgType(append([]string{r.DistroName}, strings.Fields(r.DistroLike)...)...)
	if want == "" {
		return nil
	}
	for _, p := range r.Packages {
		if p.Type == want {
			return nil
		}
	}
	return fmt.Errorf("no OS packages found for %s", r.DistroName)
}

func fromSBOM(doc *sbom.SBOM, src source.Source) *Result {
	r := &Result{ToolVersion: doc.Descriptor.Version}
	if r.ToolVersion == "" {
		r.ToolVersion = toolVersion()
	}
	if meta, ok := src.Describe().Metadata.(source.ImageMetadata); ok {
		r.ImageID = meta.ID
		if r.ImageID == "" {
			r.ImageID = meta.ManifestDigest
		}
	} else if meta, ok := src.Describe().Metadata.(*source.ImageMetadata); ok && meta != nil {
		r.ImageID = meta.ID
		if r.ImageID == "" {
			r.ImageID = meta.ManifestDigest
		}
	}
	if doc.Artifacts.LinuxDistribution != nil {
		d := doc.Artifacts.LinuxDistribution
		r.DistroName = d.ID
		if r.DistroName == "" {
			r.DistroName = d.Name
		}
		r.DistroVer = d.VersionID
		if r.DistroVer == "" {
			r.DistroVer = d.Version
		}
		if len(d.IDLike) > 0 {
			r.DistroLike = strings.Join(d.IDLike, " ")
		}
	}
	for p := range doc.Artifacts.Packages.Enumerate() {
		r.Packages = append(r.Packages, Pkg{
			Name:    p.Name,
			Version: p.Version,
			Type:    string(p.Type),
			PURL:    p.PURL,
		})
	}
	return r
}

func toolVersion() string {
	cfg := syft.DefaultCreateSBOMConfig()
	return cfg.ToolVersion
}

// registryIsLoopback reports whether ref points at localhost / 127.0.0.1 / ::1
// (with or without a port), so InsecureUseHTTP can be enabled for local registries.
func registryIsLoopback(ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return false
	}
	// Strip digest / tag noise: host is before the first '/'.
	host := ref
	if i := strings.Index(ref, "/"); i >= 0 {
		host = ref[:i]
	}
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host, "]") {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func setEnv(k, v string) (prev string, had bool) {
	prev, had = lookupEnv(k)
	_ = setenv(k, v)
	return prev, had
}

func restoreEnv(k string, prev string, had bool) {
	if !had {
		_ = unsetenv(k)
		return
	}
	_ = setenv(k, prev)
}

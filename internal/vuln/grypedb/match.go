// Package grypedb isolates all Grype library imports so the rest of the
// control plane compiles without pulling Grype's dependency graph into every
// package that only needs the vuln interfaces.
package grypedb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/anchore/grype/grype"
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/matcher"
	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/packageurl-go"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// ErrUnsupportedDistro is returned when the SBOM names a distro Grype cannot match.
var ErrUnsupportedDistro = errors.New("unsupported distro")

// UnsupportedDistroError carries the distro name/version for user-facing reasons.
type UnsupportedDistroError struct {
	Name    string
	Version string
}

func (e *UnsupportedDistroError) Error() string {
	if e == nil {
		return ErrUnsupportedDistro.Error()
	}
	name := strings.TrimSpace(e.Name)
	ver := strings.TrimSpace(e.Version)
	if name == "" {
		return "unsupported distro: unknown"
	}
	if ver == "" {
		return "unsupported distro: " + name
	}
	return "unsupported distro: " + name + " " + ver
}

func (e *UnsupportedDistroError) Is(target error) bool {
	return target == ErrUnsupportedDistro
}

// Matcher matches SBOMs using a Grype v6 database directory (contains vulnerability.db).
type Matcher struct {
	mu     sync.RWMutex
	dbDir  string
	built  time.Time
	prov   vulnerability.Provider
	closed bool
}

// OpenMatcher opens a Grype vulnerability provider from a DB directory that
// already contains vulnerability.db (not the installation root with version subdir).
func OpenMatcher(dbDir string) (*Matcher, error) {
	m := &Matcher{dbDir: dbDir}
	if err := m.reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload reopens the provider after the on-disk DB was replaced.
func (m *Matcher) Reload() error {
	return m.reload()
}

func (m *Matcher) reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("grypedb: matcher closed")
	}
	if m.prov != nil {
		_ = m.prov.Close()
		m.prov = nil
	}
	rdr, err := v6.NewReader(v6.Config{DBDirPath: m.dbDir})
	if err != nil {
		return fmt.Errorf("grypedb: open reader: %w", err)
	}
	desc, err := v6.ReadDescription(v6.Config{DBDirPath: m.dbDir}.DBFilePath())
	built := time.Now().UTC()
	if err == nil && desc != nil && !desc.Built.IsZero() {
		built = desc.Built.UTC()
	}
	m.prov = v6.NewVulnerabilityProvider(rdr)
	m.built = built
	return nil
}

// Close releases the provider.
func (m *Matcher) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.prov != nil {
		err := m.prov.Close()
		m.prov = nil
		return err
	}
	return nil
}

// BuiltAt returns the loaded DB build timestamp.
func (m *Matcher) BuiltAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.built
}

// Match runs Grype against the compact SBOM.
func (m *Matcher) Match(ctx context.Context, sbom Sbom) ([]Finding, time.Time, error) {
	m.mu.RLock()
	prov := m.prov
	built := m.built
	m.mu.RUnlock()
	if prov == nil {
		return nil, time.Time{}, fmt.Errorf("grypedb: no vulnerability database loaded")
	}
	select {
	case <-ctx.Done():
		return nil, time.Time{}, ctx.Err()
	default:
	}

	if err := checkDistroSupported(sbom); err != nil {
		return nil, time.Time{}, err
	}

	d := distroFromSbom(sbom)
	pkgs := packagesFromSbom(sbom, d)
	vm := &grype.VulnerabilityMatcher{
		VulnerabilityProvider: prov,
		Matchers:              matcher.NewDefaultMatchers(matcher.Config{}),
	}
	matches, _, err := vm.FindMatchesContext(ctx, pkgs, grypePkg.Context{Distro: d})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("grypedb: match: %w", err)
	}

	out := make([]Finding, 0, matches.Count())
	for _, mt := range matches.Sorted() {
		f := Finding{
			VulnID:  mt.Vulnerability.ID,
			Package: mt.Package.Name,
			Version: mt.Package.Version,
			PkgType: string(mt.Package.Type),
		}
		if mt.Vulnerability.Fix.State == vulnerability.FixStateFixed && len(mt.Vulnerability.Fix.Versions) > 0 {
			f.FixedVersion = mt.Vulnerability.Fix.Versions[0]
		}
		if mt.Vulnerability.Metadata != nil {
			f.Severity = strings.ToLower(mt.Vulnerability.Metadata.Severity)
			f.Description = mt.Vulnerability.Metadata.Description
			f.URLs = append(f.URLs, mt.Vulnerability.Metadata.URLs...)
		}
		if f.Severity == "" {
			f.Severity = "unknown"
		}
		out = append(out, f)
	}
	return out, built, nil
}

func distroFromSbom(sbom Sbom) *distro.Distro {
	name := strings.TrimSpace(strings.ToLower(sbom.DistroName))
	if name == "" {
		return nil
	}
	ver := strings.TrimSpace(sbom.DistroVersion)
	return distro.NewFromNameVersion(name, ver)
}

// checkDistroSupported rejects distro names Grype does not know. An empty
// DistroName is allowed (language ecosystems still match). An unknown name
// must not proceed to MatchOK with zero findings. DistroIDLike is ignored
// here because distroFromSbom only uses DistroName.
func checkDistroSupported(sbom Sbom) error {
	name := strings.TrimSpace(strings.ToLower(sbom.DistroName))
	if name == "" {
		return nil
	}
	if _, ok := distro.IDMapping[name]; ok {
		return nil
	}
	return &UnsupportedDistroError{Name: name, Version: strings.TrimSpace(sbom.DistroVersion)}
}

func packagesFromSbom(sbom Sbom, d *distro.Distro) []grypePkg.Package {
	out := make([]grypePkg.Package, 0, len(sbom.Packages))
	for i, p := range sbom.Packages {
		if p.Name == "" {
			continue
		}
		out = append(out, grypePkg.Package{
			ID:        grypePkg.ID(fmt.Sprintf("%d-%s@%s", i, p.Name, p.Version)),
			Name:      p.Name,
			Version:   p.Version,
			Type:      mapPkgType(p.Type, p.PURL),
			PURL:      p.PURL,
			Distro:    d,
			Upstreams: upstreamsFromPURL(p.Name, p.PURL),
		})
	}
	return out
}

// upstreamsFromPURL reads the source package from Syft's "upstream" PURL
// qualifier. Distro advisories (Debian, Ubuntu, Alpine, RHEL) are keyed by
// source package (pam, not libpam-modules), so without it most OS package
// matches are missed. Mirrors grype's unexported purl provider logic.
func upstreamsFromPURL(name, purl string) []grypePkg.UpstreamPackage {
	if purl == "" {
		return nil
	}
	pu, err := packageurl.FromString(purl)
	if err != nil {
		return nil
	}
	var out []grypePkg.UpstreamPackage
	for _, q := range pu.Qualifiers {
		if q.Key != syftPkg.PURLQualifierUpstream || q.Value == "" {
			continue
		}
		var up grypePkg.UpstreamPackage
		if pu.Type == packageurl.TypeRPM {
			up = upstreamFromSourceRPM(q.Value)
		} else {
			srcName, srcVer, _ := strings.Cut(q.Value, "@")
			up = grypePkg.UpstreamPackage{Name: srcName, Version: srcVer}
		}
		if up.Name == "" || up.Name == name || slices.Contains(out, up) {
			continue
		}
		out = append(out, up)
	}
	return out
}

// upstreamFromSourceRPM splits "name-version-release.src.rpm"; grype only
// uses the upstream when both name and version are known.
func upstreamFromSourceRPM(src string) grypePkg.UpstreamPackage {
	s := strings.TrimSuffix(strings.TrimSuffix(src, ".rpm"), ".src")
	rel := strings.LastIndex(s, "-")
	if rel <= 0 {
		return grypePkg.UpstreamPackage{}
	}
	ver := strings.LastIndex(s[:rel], "-")
	if ver <= 0 {
		return grypePkg.UpstreamPackage{}
	}
	return grypePkg.UpstreamPackage{Name: s[:ver], Version: s[ver+1:]}
}

func mapPkgType(t, purl string) syftPkg.Type {
	t = strings.ToLower(strings.TrimSpace(t))
	switch t {
	case "deb", "dpkg", "debian":
		return syftPkg.DebPkg
	case "rpm", "rpmbase":
		return syftPkg.RpmPkg
	case "apk", "alpine":
		return syftPkg.ApkPkg
	case "python", "pypi":
		return syftPkg.PythonPkg
	case "npm", "javascript":
		return syftPkg.NpmPkg
	case "go-module", "go", "golang":
		return syftPkg.GoModulePkg
	case "java", "maven":
		return syftPkg.JavaPkg
	case "gem", "ruby":
		return syftPkg.GemPkg
	case "dotnet", "nuget":
		return syftPkg.DotnetPkg
	}
	switch {
	case strings.HasPrefix(purl, "pkg:deb/"):
		return syftPkg.DebPkg
	case strings.HasPrefix(purl, "pkg:apk/"):
		return syftPkg.ApkPkg
	case strings.HasPrefix(purl, "pkg:rpm/"):
		return syftPkg.RpmPkg
	}
	return syftPkg.UnknownPkg
}

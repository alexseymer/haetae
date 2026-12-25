package syftsource

import "testing"

func TestIsReadError(t *testing.T) {
	const none = "x-cataloger: unable to determine packages"
	for _, tc := range []struct {
		path, reason string
		damaged      bool
		want         bool
	}{
		{"/var/lib/dpkg/status", none, true, true},
		{"/usr/lib/dpkg/status", none, true, true},
		{"/usr/lib/dpkg/status.d/base", none, true, true},
		{"/usr/lib/dpkg/status.d/base.md5sums", none, true, false},
		{"/var/lib/dpkg/status.d/base.list", none, true, false},
		{"/var/lib/rpmmanifest/container-manifest-2", none, true, true},
		{"/app/yarn.lock", none, true, true},
		{"/app/yarn.lock", none, false, false},
		{"/app/Gemfile.lock", none, true, true},
		{"/app/package-lock.json", none, true, false},
		{"/var/lib/rpm/rpmdb.sqlite", "rpm-db-cataloger: unable to parse listing of installed files for RPM DB entry: x", true, false},
		{"/app/a.jar", "java-archive-cataloger: unable to read files from java archive: zip: not a valid zip file", true, true},
	} {
		if got := isReadError(tc.path, tc.reason, func(string) bool { return tc.damaged }); got != tc.want {
			t.Errorf("isReadError(%q, %q, damaged=%v) = %v, want %v", tc.path, tc.reason, tc.damaged, got, tc.want)
		}
	}
}

#!/bin/sh
# Measures time to first value for a fresh install on this machine:
#   install-to-login       installer finished -> first successful sign-in
#   install-to-online      installer started  -> first host connected
#   install-to-first-scan  installer started  -> first container with scan status "ok"
#
# Usage: sh scripts/time-to-first-value.sh <server-image>
#   e.g. sh scripts/time-to-first-value.sh haetae-server:dev
#
# WARNING: this runs deploy/install-server.sh --enroll-this-host, which installs a
# real Haetae agent on this machine. Run it only on a disposable VM (the CI runner).
# Needs: sh, curl, jq, docker, sudo (unless run as root).
set -eu

usage() {
	echo "usage: sh scripts/time-to-first-value.sh <server-image>" >&2
	exit 2
}
[ "$#" -eq 1 ] || usage
image=$1
case "$image" in
'' | *[!A-Za-z0-9._/:@-]*) echo "invalid server image" >&2; exit 2 ;;
esac
command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 2; }

umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
installer="$root/deploy/install-server.sh"
email=ci@example.com
host=127.0.0.1
sudo_cmd=
if [ "$(id -u)" -ne 0 ]; then
	sudo_cmd=sudo
fi

work=$(mktemp -d)
cookies="$work/cookies"
install_log="$work/install.log"
body="$work/body"
cleanup() {
	rm -rf "$work"
}
trap cleanup EXIT INT TERM

now() {
	date +%s
}

# fail prints a message without any secret and exits 1.
fail() {
	echo "time-to-first-value: $1" >&2
	exit 1
}

# show_install_log prints the installer output with the one-time password removed.
show_install_log() {
	sed 's/^Password (shown once): .*/Password (shown once): <redacted>/' "$install_log" >&2 || true
}

start=$(now)

# Installer output holds the one-time password: keep it in a private file, never echo it.
if ! $sudo_cmd env HAETAE_HOST="$host" HAETAE_ADMIN_EMAIL="$email" HAETAE_IMAGE="$image" \
	HAETAE_NO_PULL=1 sh "$installer" --enroll-this-host >"$install_log" 2>&1; then
	show_install_log
	fail "installer failed"
fi

url=$(sed -n 's/^Open \(https:[^ ]*\) and sign in as .*/\1/p' "$install_log" | tail -n 1)
password=$(sed -n 's/^Password (shown once): //p' "$install_log" | tail -n 1)
case "$url" in
'' | *[!A-Za-z0-9.:/_-]*) show_install_log; fail "installer output has no usable URL" ;;
esac
case "$password" in
'' | *[!A-Za-z0-9_-]*) fail "installer output has no usable password" ;;
esac
api=$url

# Sign in. The password is written to curl's stdin, never to argv or a log.
printf '{"email":"%s","password":"%s"}' "$email" "$password" |
	curl -fsS -k -c "$cookies" -H 'Content-Type: application/json' -H 'X-Haetae-Request: 1' \
		--data-binary @- -o /dev/null "$api/api/login" || fail "sign-in failed"
password=
logged_in=$(now)

# Wait for the enrolled host to connect.
host_id=
deadline=$((logged_in + 900))
while :; do
	if curl -fsS -k -b "$cookies" "$api/api/hosts" -o "$body" 2>/dev/null; then
		host_id=$(jq -r '[.hosts[] | select(.connected == true) | .id][0] // empty' "$body")
		[ -n "$host_id" ] && break
	fi
	[ "$(now)" -lt "$deadline" ] || fail "no host came online within 15 minutes"
	sleep 2
done
online=$(now)

# Wait for the first container scan with status "ok". "pending" and "failed" do not count.
deadline=$((online + 900))
while :; do
	if curl -fsS -k -b "$cookies" "$api/api/hosts/$host_id/vulnerabilities" -o "$body" 2>/dev/null; then
		if [ "$(jq -r '[.containers[]? | select(.scan.status == "ok")] | length' "$body")" -gt 0 ]; then
			break
		fi
	fi
	[ "$(now)" -lt "$deadline" ] || fail "no container scan reached \"ok\" within 15 minutes"
	sleep 2
done
scanned=$(now)

login_s=$((logged_in - start))
online_s=$((online - start))
scan_s=$((scanned - start))
echo "MEASURE install-to-login $login_s"
echo "MEASURE install-to-online $online_s"
echo "MEASURE install-to-first-scan $scan_s"

if [ "$scan_s" -ge 600 ]; then
	fail "install-to-first-scan ${scan_s}s is 600s or more"
fi

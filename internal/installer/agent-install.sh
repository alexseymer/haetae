#!/bin/sh
# Installs haetae-agent from the control plane's /download/ tree, enrolls it,
# and optionally installs a systemd unit. Invoked as:
#   sh -s -- --server URL --token TOKEN --ca-pin PIN --web URL [--web-pin PIN] [--legacy-docker-group]
set -eu

SERVER=
TOKEN=
CA_PIN=
WEB=
WEB_PIN=
LEGACY_DOCKER_GROUP=0

usage() {
	echo "usage: sh -s -- --server URL --token TOKEN --ca-pin PIN --web URL [--web-pin PIN] [--legacy-docker-group]" >&2
}

die() {
	echo "haetae-agent install: $*" >&2
	exit 1
}

while [ $# -gt 0 ]; do
	case "$1" in
	--server)
		[ $# -ge 2 ] || die "missing value for --server"
		SERVER=$2
		shift 2
		;;
	--token)
		[ $# -ge 2 ] || die "missing value for --token"
		TOKEN=$2
		shift 2
		;;
	--ca-pin)
		[ $# -ge 2 ] || die "missing value for --ca-pin"
		CA_PIN=$2
		shift 2
		;;
	--web)
		[ $# -ge 2 ] || die "missing value for --web"
		WEB=$2
		shift 2
		;;
	--web-pin)
		[ $# -ge 2 ] || die "missing value for --web-pin"
		WEB_PIN=$2
		shift 2
		;;
	--legacy-docker-group)
		LEGACY_DOCKER_GROUP=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage
		die "unknown flag: $1"
		;;
	esac
done

[ -n "$SERVER" ] || {
	usage
	die "--server is required"
}
[ -n "$TOKEN" ] || {
	usage
	die "--token is required"
}
[ -n "$CA_PIN" ] || {
	usage
	die "--ca-pin is required"
}
[ -n "$WEB" ] || {
	usage
	die "--web is required"
}

PREFIX=${HAETAE_PREFIX-}
if [ -z "$PREFIX" ] && [ "$(id -u)" -ne 0 ]; then
	die "must run as root (or set HAETAE_PREFIX for a prefixed install)"
fi

[ "$(uname -s)" = Linux ] || die "Linux is required (got $(uname -s))"
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v mktemp >/dev/null 2>&1 || die "mktemp is required"

case "$(uname -m)" in
x86_64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "unsupported architecture: $(uname -m)" ;;
esac

# Strip trailing slashes so /download/ joins cleanly.
while [ "$WEB" != "${WEB%/}" ]; do
	WEB=${WEB%/}
done

AGENT_NAME=haetae-agent-linux-$ARCH
INVENTORY_NAME=haetae-inventory-linux-$ARCH
PROXY_NAME=haetae-dockerproxy-linux-$ARCH
BIN_DIR=$PREFIX/usr/local/bin
STATE_DIR=$PREFIX/var/lib/haetae-agent
BIN=$BIN_DIR/haetae-agent
INVENTORY_BIN=$BIN_DIR/haetae-inventory
PROXY_BIN=$BIN_DIR/haetae-dockerproxy

step=0
progress() {
	step=$((step + 1))
	echo "$step. $*"
}

download() {
	# $1 = remote path under $WEB, $2 = local file
	if [ -n "$WEB_PIN" ]; then
		# -k skips the public-CA check; --pinnedpubkey is the authentication.
		curl -fsS --max-time 120 -k --pinnedpubkey "$WEB_PIN" -o "$2" "$WEB/$1"
	else
		curl -fsS --max-time 120 -o "$2" "$WEB/$1"
	fi
}

# Single-quote a path for a systemd unit value (escape embedded ' as '\'').
unit_quote() {
	printf "'"
	rest=$1
	while [ -n "$rest" ]; do
		case "$rest" in
		*"'"*)
			printf '%s' "${rest%%\'*}"
			printf "'\\''"
			rest=${rest#*\'}
			;;
		*)
			printf '%s' "$rest"
			rest=
			;;
		esac
	done
	printf "'"
}

# True when haetae-agent is a member of the docker group.
agent_in_docker_group() {
	id -nG haetae-agent 2>/dev/null | tr ' ' '\n' | grep -qx docker
}

progress "Downloading $AGENT_NAME and $INVENTORY_NAME"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

download "download/$AGENT_NAME" "$TMP/$AGENT_NAME"
download "download/$INVENTORY_NAME" "$TMP/$INVENTORY_NAME"
if [ "$LEGACY_DOCKER_GROUP" -eq 0 ]; then
	progress "Downloading $PROXY_NAME"
	download "download/$PROXY_NAME" "$TMP/$PROXY_NAME"
fi
download download/SHA256SUMS "$TMP/SHA256SUMS"

# verify_sum NAME — sets SUM_LINE for the named file and checks it.
verify_sum() {
	_name=$1
	SUM_LINE=
	# Match the filename as the second field (GNU "hash  name" or "hash *name").
	while IFS= read -r line || [ -n "$line" ]; do
		[ -n "$line" ] || continue
		hash=${line%% *}
		if [ -z "$hash" ] || [ "$hash" = "$line" ]; then
			continue
		fi
		rest=${line#"$hash"}
		# Trim leading IFS whitespace without relying on xargs/sed.
		while [ "${rest# }" != "$rest" ] || [ "${rest#	}" != "$rest" ]; do
			rest=${rest# }
			rest=${rest#	}
		done
		file=${rest#\*}
		if [ "$file" = "$_name" ]; then
			SUM_LINE=$line
			break
		fi
	done <"$TMP/SHA256SUMS"
	[ -n "$SUM_LINE" ] || die "no SHA256SUMS entry for $_name (aborting; nothing installed)"
	# Verify in the temp dir so sha256sum finds the file by the name in the line.
	if ! (cd "$TMP" && echo "$SUM_LINE" | sha256sum -c - >/dev/null); then
		die "checksum mismatch for $_name (aborting; nothing installed)"
	fi
}

progress "Verifying checksums"
verify_sum "$AGENT_NAME"
verify_sum "$INVENTORY_NAME"
if [ "$LEGACY_DOCKER_GROUP" -eq 0 ]; then
	verify_sum "$PROXY_NAME"
fi

progress "Installing binaries to $BIN_DIR"
mkdir -p "$BIN_DIR" "$STATE_DIR"
cp "$TMP/$AGENT_NAME" "$BIN"
cp "$TMP/$INVENTORY_NAME" "$INVENTORY_BIN"
chmod 0755 "$BIN" "$INVENTORY_BIN"
if [ "$LEGACY_DOCKER_GROUP" -eq 0 ]; then
	cp "$TMP/$PROXY_NAME" "$PROXY_BIN"
	chmod 0755 "$PROXY_BIN"
fi
chmod 0700 "$STATE_DIR"

if [ -f "$STATE_DIR/identity.json" ]; then
	progress "Already enrolled at $STATE_DIR; skipping enroll (safe to re-run for upgrades)"
else
	progress "Enrolling with the control plane"
	# Pass the token via the environment so it does not appear on argv / ps.
	HAETAE_ENROLL_TOKEN=$TOKEN "$BIN" enroll --server "$SERVER" --ca-pin "$CA_PIN" --state-dir "$STATE_DIR"
fi

if [ "${HAETAE_SKIP_SYSTEMD-}" = 1 ]; then
	progress "Skipping systemd (HAETAE_SKIP_SYSTEMD=1)"
	echo "Installed $BIN and state in $STATE_DIR."
	exit 0
fi

if [ -n "$PREFIX" ]; then
	die "HAETAE_PREFIX is set; prefix installs are for tests/packaging and cannot install a systemd unit"
fi

progress "Creating system user haetae-agent"
if ! getent passwd haetae-agent >/dev/null 2>&1; then
	useradd --system --no-create-home --shell /usr/sbin/nologin haetae-agent
fi

UNIT_DIR=/etc/systemd/system
AGENT_UNIT=$UNIT_DIR/haetae-agent.service
PROXY_UNIT=$UNIT_DIR/haetae-dockerproxy.service
BIN_Q=$(unit_quote "$BIN")
STATE_Q=$(unit_quote "$STATE_DIR")
PROXY_BIN_Q=$(unit_quote "$PROXY_BIN")

write_agent_unit_legacy() {
	cat >"$AGENT_UNIT" <<EOF
[Unit]
Description=Haetae host agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=haetae-agent
ExecStart=$BIN_Q run --state-dir $STATE_Q
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$STATE_Q
# The agent delegates its cgroup. It moves itself into a leaf (100M max) and
# runs the inventory helper in sibling leaves capped at 256M. Measured on a
# host that scanned 1-2.5 GB images: the unit total sat at about 390-400 MB
# after the helper was already killed, mostly page cache from reading image
# layers, and the kernel killed the agent at that limit. Hence 1G here.
Delegate=memory pids cpu
MemoryMax=1G
ProtectKernelModules=yes
# CAP_NET_ADMIN and AF_NETLINK for the conntrack listener. The agent clears
# its ambient set at start so child processes do not inherit the capability.
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
}

write_agent_unit_proxy() {
	cat >"$AGENT_UNIT" <<EOF
[Unit]
Description=Haetae host agent
After=network-online.target haetae-dockerproxy.service
Wants=network-online.target
Requires=haetae-dockerproxy.service

[Service]
Type=simple
User=haetae-agent
ExecStart=$BIN_Q run --state-dir $STATE_Q
Environment=HAETAE_AGENT_DOCKER_SOCKET=/run/haetae/agent.sock
Environment=HAETAE_AGENT_INVENTORY_DOCKER_SOCKET=/run/haetae/inventory.sock
Environment=HAETAE_AGENT_DEPLOY_DOCKER_HOST=unix:///run/haetae/deploy.sock
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$STATE_Q
# The agent delegates its cgroup. It moves itself into a leaf (100M max) and
# runs the inventory helper in sibling leaves capped at 256M. Measured on a
# host that scanned 1-2.5 GB images: the unit total sat at about 390-400 MB
# after the helper was already killed, mostly page cache from reading image
# layers, and the kernel killed the agent at that limit. Hence 1G here.
Delegate=memory pids cpu
MemoryMax=1G
ProtectKernelModules=yes
# CAP_NET_ADMIN and AF_NETLINK for the conntrack listener. The agent clears
# its ambient set at start so child processes do not inherit the capability.
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
}

write_proxy_unit() {
	# Group=haetae-agent so RuntimeDirectory /run/haetae is owned
	# haetae-dockerproxy:haetae-agent mode 0750 (agent can traverse). docker is
	# only a supplementary group for reading /var/run/docker.sock.
	cat >"$PROXY_UNIT" <<EOF
[Unit]
Description=Haetae Docker socket proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=haetae-dockerproxy
Group=haetae-agent
SupplementaryGroups=docker
ExecStart=$PROXY_BIN_Q --upstream /var/run/docker.sock --runtime-dir /run/haetae --group haetae-agent
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
MemoryMax=64M
RuntimeDirectory=haetae
RuntimeDirectoryMode=0750

[Install]
WantedBy=multi-user.target
EOF
}

wait_agent_active() {
	i=0
	while [ "$i" -lt 60 ]; do
		if systemctl is-active --quiet haetae-agent; then
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	return 1
}

# Marker for detecting a flapping agent (NRestarts preferred, else ActiveEnterTimestamp).
agent_restart_marker() {
	_line=$(systemctl show -p NRestarts haetae-agent 2>/dev/null || true)
	case "$_line" in
	NRestarts=*)
		printf '%s\n' "$_line"
		return 0
		;;
	esac
	_line=$(systemctl show -p ActiveEnterTimestamp haetae-agent 2>/dev/null || true)
	printf '%s\n' "$_line"
}

# True when the agent is active and did not restart during a settle period.
wait_agent_stable() {
	if ! wait_agent_active; then
		return 1
	fi
	_before=$(agent_restart_marker)
	sleep 10
	if ! systemctl is-active --quiet haetae-agent; then
		return 1
	fi
	_after=$(agent_restart_marker)
	if [ "$_before" != "$_after" ]; then
		echo "haetae-agent install: haetae-agent restarted during settle ($_before -> $_after)" >&2
		return 1
	fi
	return 0
}

# Run a command as haetae-agent (tests stub runuser/setpriv/su via PATH).
run_as_haetae_agent() {
	if command -v runuser >/dev/null 2>&1; then
		runuser -u haetae-agent -- "$@"
		return $?
	fi
	if command -v setpriv >/dev/null 2>&1; then
		setpriv --reuid=haetae-agent --regid=haetae-agent --init-groups -- "$@"
		return $?
	fi
	if command -v su >/dev/null 2>&1; then
		# $0/$@ must expand in the su child shell, not here.
		# shellcheck disable=SC2016
		su -s /bin/sh haetae-agent -c '"$0" "$@"' -- "$@"
		return $?
	fi
	return 127
}

# Prove the agent user can reach the proxy sockets (root --check cannot).
check_proxy_as_agent() {
	_ec=0
	run_as_haetae_agent "$PROXY_BIN" --check || _ec=$?
	if [ "$_ec" -eq 127 ]; then
		die "cannot run haetae-dockerproxy --check as haetae-agent (need runuser, setpriv, or su); leaving configuration unchanged; pass --legacy-docker-group if this host cannot drop privileges"
	fi
	if [ "$_ec" -ne 0 ]; then
		return 1
	fi
	return 0
}

restore_agent_unit() {
	if [ -f "$TMP/haetae-agent.service.bak" ]; then
		cp "$TMP/haetae-agent.service.bak" "$AGENT_UNIT"
		systemctl daemon-reload || true
		systemctl restart haetae-agent || true
		echo "haetae-agent install: restored previous haetae-agent.service after failure" >&2
	fi
}

chown -R haetae-agent:haetae-agent "$STATE_DIR"

if [ "$LEGACY_DOCKER_GROUP" -eq 1 ]; then
	if getent group docker >/dev/null 2>&1; then
		echo "warning: adding haetae-agent to the docker group grants root-equivalent access on this host; the agent can run containers with any privileges" >&2
		usermod -aG docker haetae-agent
	fi
	if ! command -v docker >/dev/null 2>&1; then
		echo "warning: Docker is not installed; the agent needs the Docker Engine API socket" >&2
	fi
	progress "Writing $AGENT_UNIT (--legacy-docker-group)"
	mkdir -p "$UNIT_DIR"
	write_agent_unit_legacy
	progress "Enabling and starting haetae-agent"
	systemctl daemon-reload
	systemctl enable haetae-agent
	systemctl restart haetae-agent
	if wait_agent_active; then
		progress "haetae-agent is active"
		echo "Install complete (--legacy-docker-group)."
		exit 0
	fi
	die "haetae-agent failed to become active; see: journalctl -u haetae-agent"
fi

# Default path: Docker socket proxy. Agent stays out of the docker group.
getent group docker >/dev/null 2>&1 || die "docker group not found; install Docker or pass --legacy-docker-group"
if ! command -v docker >/dev/null 2>&1; then
	echo "warning: Docker is not installed; the agent needs the Docker Engine API socket" >&2
fi

progress "Creating system user haetae-dockerproxy"
if ! getent passwd haetae-dockerproxy >/dev/null 2>&1; then
	useradd --system --no-create-home --shell /usr/sbin/nologin haetae-dockerproxy
fi
usermod -aG docker haetae-dockerproxy

WAS_IN_DOCKER=0
if agent_in_docker_group; then
	WAS_IN_DOCKER=1
fi

progress "Writing $PROXY_UNIT"
mkdir -p "$UNIT_DIR"
write_proxy_unit

progress "Enabling and starting haetae-dockerproxy"
systemctl daemon-reload
systemctl enable haetae-dockerproxy
systemctl restart haetae-dockerproxy

i=0
while [ "$i" -lt 30 ]; do
	if systemctl is-active --quiet haetae-dockerproxy; then
		break
	fi
	i=$((i + 1))
	sleep 1
done
if ! systemctl is-active --quiet haetae-dockerproxy; then
	die "haetae-dockerproxy failed to become active; leaving agent configuration unchanged; see: journalctl -u haetae-dockerproxy"
fi

progress "Checking Docker proxy sockets"
if ! "$PROXY_BIN" --check; then
	die "haetae-dockerproxy --check failed; leaving agent configuration and docker group unchanged"
fi

progress "Checking Docker proxy sockets as haetae-agent"
if ! check_proxy_as_agent; then
	die "haetae-dockerproxy --check as haetae-agent failed; leaving agent configuration and docker group unchanged; pass --legacy-docker-group if the agent cannot use the proxy"
fi

# Upgrade safety: only rewrite the agent unit after the proxy is verified.
if [ -f "$AGENT_UNIT" ]; then
	cp "$AGENT_UNIT" "$TMP/haetae-agent.service.bak"
fi

progress "Writing $AGENT_UNIT"
write_agent_unit_proxy

progress "Enabling and starting haetae-agent"
systemctl daemon-reload
systemctl enable haetae-agent
systemctl restart haetae-agent

if ! wait_agent_stable; then
	restore_agent_unit
	die "haetae-agent failed to stay active after switching to the proxy; previous unit restored and docker group left unchanged; see: journalctl -u haetae-agent"
fi

progress "Re-checking Docker proxy sockets as haetae-agent"
if ! check_proxy_as_agent; then
	restore_agent_unit
	die "haetae-dockerproxy --check as haetae-agent failed after switching the agent unit; previous unit restored and docker group left unchanged"
fi

progress "haetae-agent is active"

# Only after a verified proxy and a stable agent: drop docker-group membership.
if [ "$WAS_IN_DOCKER" -eq 1 ]; then
	progress "Removing haetae-agent from the docker group"
	if ! gpasswd -d haetae-agent docker; then
		die "failed to remove haetae-agent from the docker group (proxy and agent are running; retry or run: gpasswd -d haetae-agent docker)"
	fi
fi

echo "Install complete."
exit 0

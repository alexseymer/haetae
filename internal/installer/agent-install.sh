#!/bin/sh
# Installs haetae-agent from the control plane's /download/ tree, enrolls it,
# and optionally installs a systemd unit. Invoked as:
#   sh -s -- --server URL --token TOKEN --ca-pin PIN --web URL [--web-pin PIN] [--legacy-docker-group] [--mode observe|restart|deploy]
set -eu
umask 022

SERVER=
TOKEN=
CA_PIN=
WEB=
WEB_PIN=
LEGACY_DOCKER_GROUP=0
# Empty: keep the mode of an existing agent unit, else deploy for an upgrade
# and observe for a new install (resolved once the unit path is known).
MODE=

usage() {
	echo "usage: sh -s -- --server URL --token TOKEN --ca-pin PIN --web URL [--web-pin PIN] [--legacy-docker-group] [--mode observe|restart|deploy]" >&2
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
	--mode)
		[ $# -ge 2 ] || die "missing value for --mode"
		case "$2" in
		observe | restart | deploy) MODE=$2 ;;
		*) die "--mode must be observe, restart or deploy" ;;
		esac
		shift 2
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

# Copy SRC to DEST via DEST.new then mv -f, so a running binary can be replaced
# (avoids ETXTBSY from cp onto an executing file). A failed cp or mv removes the
# partial DEST.new and stops; the previous DEST is left as it was.
install_binary() {
	_src=$1
	_dest=$2
	if ! cp "$_src" "$_dest.new"; then
		rm -f "$_dest.new"
		die "failed to copy $_src to $_dest.new"
	fi
	chmod 0755 "$_dest.new"
	if ! mv -f "$_dest.new" "$_dest"; then
		rm -f "$_dest.new"
		die "failed to move $_dest.new onto $_dest"
	fi
}

# Source-only seam for unit/integration tests of helpers above.
if [ "${HAETAE_INSTALLER_SOURCE_ONLY-}" = 1 ]; then
	# shellcheck disable=SC2317
	return 0 2>/dev/null || exit 0
fi

# Fail closed before download/enroll/binary install when the host cannot finish.
if [ "${HAETAE_SKIP_SYSTEMD-}" != 1 ] && [ -z "$PREFIX" ]; then
	command -v systemctl >/dev/null 2>&1 || die "systemctl is required"
	command -v useradd >/dev/null 2>&1 || die "useradd is required"
	command -v usermod >/dev/null 2>&1 || die "usermod is required"
	command -v gpasswd >/dev/null 2>&1 || die "gpasswd is required"
	if [ "$LEGACY_DOCKER_GROUP" -eq 0 ]; then
		getent group docker >/dev/null 2>&1 || die "docker group not found; install Docker or pass --legacy-docker-group"
	elif ! getent group docker >/dev/null 2>&1; then
		echo "warning: docker group not found; continuing with --legacy-docker-group (agent Docker access will not work until the group exists)" >&2
	fi
fi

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
install_binary "$TMP/$AGENT_NAME" "$BIN"
install_binary "$TMP/$INVENTORY_NAME" "$INVENTORY_BIN"
if [ "$LEGACY_DOCKER_GROUP" -eq 0 ]; then
	install_binary "$TMP/$PROXY_NAME" "$PROXY_BIN"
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
PRE_PROXY_BAK=$UNIT_DIR/haetae-agent.service.pre-proxy
# Copy of an already-proxy unit taken before a re-run overwrites it.
PRE_SWITCH_BAK=$UNIT_DIR/haetae-agent.service.pre-switch
# Copy of the current agent unit taken before --legacy-docker-group overwrites it.
PRE_LEGACY_BAK=$UNIT_DIR/haetae-agent.service.pre-legacy
# 1 only when no agent unit existed before this run's switch.
FRESH_UNIT=0
# 1 only when this run added haetae-agent to the docker group.
LEGACY_ADDED_DOCKER=0
LEGACY_RESTORE_STATE=
# 1 while wait_agent_settled must also prove the agent user can use the proxy.
_proxy_check=0
BIN_Q=$(unit_quote "$BIN")
STATE_Q=$(unit_quote "$STATE_DIR")
PROXY_BIN_Q=$(unit_quote "$PROXY_BIN")

# Host mode. An existing agent unit keeps its mode (a unit without --mode is
# today's deploy behaviour); a new install observes.
if [ -z "$MODE" ]; then
	if [ -f "$AGENT_UNIT" ]; then
		MODE=$(sed -n 's/^ExecStart=.* --mode \([^ ]*\).*$/\1/p' "$AGENT_UNIT" | head -n 1)
		[ -n "$MODE" ] || MODE=deploy
	else
		MODE=observe
	fi
fi
case "$MODE" in
observe | restart | deploy) ;;
*) die "the existing $AGENT_UNIT has an unknown --mode ($MODE); pass --mode observe, restart or deploy" ;;
esac
case "$MODE" in
observe) AGENT_SOCKET=/run/haetae/observe.sock ;;
*) AGENT_SOCKET=/run/haetae/agent.sock ;;
esac
DEPLOY_ENV=
if [ "$MODE" = deploy ]; then
	DEPLOY_ENV="Environment=HAETAE_AGENT_DEPLOY_DOCKER_HOST=unix:///run/haetae/deploy.sock"
fi
progress "Host mode: $MODE"

write_agent_unit_legacy() {
	cat >"$AGENT_UNIT" <<EOF || return 1
[Unit]
Description=Haetae host agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=haetae-agent
ExecStart=$BIN_Q run --state-dir $STATE_Q --mode $MODE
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
	cat >"$AGENT_UNIT" <<EOF || return 1
[Unit]
Description=Haetae host agent
After=network-online.target haetae-dockerproxy.service
Wants=network-online.target
Requires=haetae-dockerproxy.service

[Service]
Type=simple
User=haetae-agent
ExecStart=$BIN_Q run --state-dir $STATE_Q --mode $MODE
Environment=HAETAE_AGENT_DOCKER_SOCKET=$AGENT_SOCKET
Environment=HAETAE_AGENT_INVENTORY_DOCKER_SOCKET=/run/haetae/inventory.sock
$DEPLOY_ENV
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
After=docker.service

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

# Marker for detecting a flapping agent. NRestarts is checked first, and only
# when it is a number. Otherwise ActiveEnterTimestamp is used when it has a
# value. Prints nothing when both are really unavailable (an empty marker
# means the restart state is unknown).
agent_restart_marker() {
	_line=$(systemctl show -p NRestarts haetae-agent 2>/dev/null || true)
	case "$_line" in
	NRestarts=[0-9]*)
		printf '%s\n' "$_line"
		return 0
		;;
	esac
	_line=$(systemctl show -p ActiveEnterTimestamp haetae-agent 2>/dev/null || true)
	case "$_line" in
	ActiveEnterTimestamp=) ;;
	ActiveEnterTimestamp=*)
		printf '%s\n' "$_line"
		return 0
		;;
	esac
	return 0
}

# Active, and NRestarts unchanged, every 3s for 30s. When _proxy_check=1, each
# step also requires check_proxy_as_agent. One failure fails the wait.
# Callers after a unit switch must restore; this function only returns a code.
wait_agent_settled() {
	if ! wait_agent_active; then
		return 1
	fi
	_before=$(agent_restart_marker)
	if [ -z "$_before" ]; then
		echo "haetae-agent install: could not read the restart state of haetae-agent" >&2
		return 1
	fi
	_elapsed=0
	while [ "$_elapsed" -lt 30 ]; do
		if ! systemctl is-active --quiet haetae-agent; then
			return 1
		fi
		_after=$(agent_restart_marker)
		if [ -z "$_after" ]; then
			echo "haetae-agent install: could not read the restart state of haetae-agent" >&2
			return 1
		fi
		if [ "$_before" != "$_after" ]; then
			if [ "$_proxy_check" -eq 1 ]; then
				echo "haetae-agent install: haetae-agent restarted during proxy settle ($_before -> $_after)" >&2
			else
				echo "haetae-agent install: haetae-agent restarted during settle ($_before -> $_after)" >&2
			fi
			return 1
		fi
		if [ "$_proxy_check" -eq 1 ]; then
			if ! check_proxy_as_agent; then
				return 1
			fi
		fi
		sleep 3
		_elapsed=$((_elapsed + 3))
	done
	return 0
}

# After switching to the proxy: the 30s settle plus the agent-user proxy check.
wait_agent_proxy_ok() {
	_proxy_check=1
	_ec=0
	wait_agent_settled || _ec=$?
	_proxy_check=0
	return "$_ec"
}

# Wait until the four proxy sockets exist and --check passes (Type=simple
# does not wait for the sockets itself). --check dials every profile socket.
wait_proxy_sockets() {
	_elapsed=0
	while [ "$_elapsed" -lt 30 ]; do
		if [ -e /run/haetae/agent.sock ] && [ -e /run/haetae/inventory.sock ] && [ -e /run/haetae/deploy.sock ] && [ -e /run/haetae/observe.sock ]; then
			if run_proxy_check; then
				return 0
			fi
		fi
		sleep 1
		_elapsed=$((_elapsed + 1))
	done
	return 1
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

# haetae-dockerproxy --check, under timeout 5 when timeout(1) exists, so a hung
# check cannot stretch a 30s wait into a hang. Status is the check's status.
run_proxy_check() {
	_rc=0
	if command -v timeout >/dev/null 2>&1; then
		timeout 5 "$PROXY_BIN" --check || _rc=$?
		return "$_rc"
	fi
	"$PROXY_BIN" --check || _rc=$?
	return "$_rc"
}

# Prove the agent user can reach the proxy sockets (root --check cannot).
# Returns a code only: 2 when nothing can run the check (exit 127), 1 on any
# other failure. Callers before the switch die; callers after it restore.
check_proxy_as_agent() {
	_ec=0
	if command -v timeout >/dev/null 2>&1; then
		run_as_haetae_agent timeout 5 "$PROXY_BIN" --check || _ec=$?
	else
		run_as_haetae_agent "$PROXY_BIN" --check || _ec=$?
	fi
	if [ "$_ec" -eq 127 ]; then
		echo "haetae-agent install: cannot run haetae-dockerproxy --check as haetae-agent: need runuser, setpriv or su, or the binary is not executable" >&2
		return 2
	fi
	if [ "$_ec" -ne 0 ]; then
		return 1
	fi
	return 0
}

# Persist a pre-proxy copy of the agent unit outside $TMP so a re-run cannot
# lose the original. Only write when the current unit is not already proxy-based.
backup_agent_unit_if_needed() {
	if [ ! -f "$AGENT_UNIT" ]; then
		return 0
	fi
	if grep -q haetae-dockerproxy "$AGENT_UNIT" 2>/dev/null; then
		return 0
	fi
	cp "$AGENT_UNIT" "$PRE_PROXY_BAK"
}

# Write the proxy-pointing agent unit and bring it up. Callers must restore on failure.
switch_agent_to_proxy() {
	# A failed write must not be ignored: the caller restores and the old unit stays.
	write_agent_unit_proxy || return 1
	if ! systemctl daemon-reload; then
		return 1
	fi
	if ! systemctl enable haetae-agent; then
		return 1
	fi
	if ! systemctl restart haetae-agent; then
		return 1
	fi
	return 0
}

# Copy _from onto the agent unit, enable it, and restart once.
# _what is the noun phrase in "restored <what> after failure".
restore_unit_from() {
	_from=$1
	_what=$2
	# 1 when the unit file was copied back but the following restart failed.
	RESTORE_RESTART_FAILED=0
	if ! cp "$_from" "$AGENT_UNIT"; then
		echo "haetae-agent install: WARNING: failed to copy $_from back onto haetae-agent.service" >&2
		return 1
	fi
	systemctl daemon-reload || true
	systemctl enable haetae-agent || true
	echo "haetae-agent install: restored $_what after failure" >&2
	if ! systemctl restart haetae-agent; then
		RESTORE_RESTART_FAILED=1
		echo "haetae-agent install: WARNING: restart of haetae-agent failed after restore; haetae-agent is NOT running" >&2
	fi
	return 0
}

# Put a previous unit back. Disable and remove the unit only when this run
# created it (FRESH_UNIT=1) and there is no saved copy.
restore_agent_unit() {
	if [ -f "$PRE_PROXY_BAK" ]; then
		restore_unit_from "$PRE_PROXY_BAK" "previous haetae-agent.service" || return 1
		return 0
	fi
	if [ -f "$PRE_SWITCH_BAK" ]; then
		restore_unit_from "$PRE_SWITCH_BAK" "previous proxy haetae-agent.service" || return 1
		return 0
	fi
	if [ "$FRESH_UNIT" -eq 1 ] && [ -f "$AGENT_UNIT" ]; then
		systemctl disable --now haetae-agent || true
		rm -f "$AGENT_UNIT"
		systemctl daemon-reload || true
		echo "haetae-agent install: disabled haetae-agent and removed its unit (no previous unit to restore)" >&2
		return 0
	fi
	echo "haetae-agent install: no previous agent unit to restore; left agent configuration unchanged" >&2
}

# One restart: restore_agent_unit restarts the restored unit. Do not restart again.
# UNDO_STATE says what this undo actually did (gpasswd -a, the restore, the
# restart). When all three succeeded it keeps the historical success phrase.
undo_leave_docker_group() {
	_gp=0
	gpasswd -a haetae-agent docker || _gp=$?
	RESTORE_RESTART_FAILED=0
	_rs=0
	restore_agent_unit || _rs=$?
	if [ "$_gp" -eq 0 ] && [ "$_rs" -eq 0 ] && [ "$RESTORE_RESTART_FAILED" -eq 0 ]; then
		UNDO_STATE="re-added docker group and restored previous unit"
		return 0
	fi
	if [ "$_gp" -eq 0 ]; then
		_gp_part="re-added docker group (gpasswd -a exited 0)"
	else
		_gp_part="gpasswd -a haetae-agent docker failed (exited $_gp)"
	fi
	if [ "$_rs" -ne 0 ]; then
		_rs_part="failed to restore previous unit"
		_restart_part="restart of haetae-agent was not attempted"
	elif [ "$RESTORE_RESTART_FAILED" -eq 1 ]; then
		_rs_part="restored previous unit"
		_restart_part="restart of haetae-agent failed"
	else
		_rs_part="restored previous unit"
		_restart_part="restart of haetae-agent succeeded"
	fi
	UNDO_STATE="$_gp_part; $_rs_part; $_restart_part"
}

# Roll back a --legacy-docker-group switch that did not stay up.
# Sets LEGACY_RESTORE_STATE to a phrase that says what the host looks like now.
restore_pre_legacy() {
	LEGACY_RESTORE_STATE="failed to restore the previous proxy unit"
	if ! cp "$PRE_LEGACY_BAK" "$AGENT_UNIT"; then
		echo "haetae-agent install: WARNING: failed to copy $PRE_LEGACY_BAK back onto haetae-agent.service" >&2
		return 1
	fi
	rm -f "$PRE_LEGACY_BAK"
	systemctl daemon-reload || true
	systemctl enable haetae-agent || true
	LEGACY_RESTORE_STATE="restored previous proxy-based haetae-agent.service"
	if ! systemctl restart haetae-agent; then
		echo "haetae-agent install: WARNING: restart of haetae-agent failed after restore; haetae-agent is NOT running" >&2
		LEGACY_RESTORE_STATE="$LEGACY_RESTORE_STATE; haetae-agent is NOT running"
	else
		LEGACY_RESTORE_STATE="$LEGACY_RESTORE_STATE; restarted haetae-agent"
	fi
	if [ "$LEGACY_ADDED_DOCKER" -eq 1 ]; then
		if gpasswd -d haetae-agent docker; then
			LEGACY_RESTORE_STATE="$LEGACY_RESTORE_STATE; removed haetae-agent from the docker group added in this run"
		else
			echo "haetae-agent install: WARNING: failed to remove haetae-agent from the docker group" >&2
			LEGACY_RESTORE_STATE="$LEGACY_RESTORE_STATE; failed to remove haetae-agent from the docker group"
		fi
	else
		LEGACY_RESTORE_STATE="$LEGACY_RESTORE_STATE; left docker group membership unchanged"
	fi
	echo "haetae-agent install: $LEGACY_RESTORE_STATE" >&2
}

legacy_fail() {
	if [ -f "$PRE_LEGACY_BAK" ]; then
		restore_pre_legacy || true
		die "$*; $LEGACY_RESTORE_STATE"
	fi
	die "$*"
}

chown -R haetae-agent:haetae-agent "$STATE_DIR"

if [ "$LEGACY_DOCKER_GROUP" -eq 1 ]; then
	mkdir -p "$UNIT_DIR"
	# Keep whatever unit is installed so a failed switch can put it back.
	# The copy is before usermod and before the unit is rewritten. A failed
	# copy dies before either of those.
	if [ -f "$AGENT_UNIT" ]; then
		if ! cp "$AGENT_UNIT" "$PRE_LEGACY_BAK"; then
			rm -f "$PRE_LEGACY_BAK"
			die "failed to save the current haetae-agent.service before --legacy-docker-group; left it unchanged"
		fi
	fi
	if getent group docker >/dev/null 2>&1; then
		if ! agent_in_docker_group; then
			LEGACY_ADDED_DOCKER=1
		fi
		echo "warning: adding haetae-agent to the docker group grants root-equivalent access on this host; the agent can run containers with any privileges" >&2
		usermod -aG docker haetae-agent || legacy_fail "usermod -aG docker haetae-agent failed"
	fi
	if ! command -v docker >/dev/null 2>&1; then
		echo "warning: Docker is not installed; the agent needs the Docker Engine API socket" >&2
	fi
	echo "warning: With --legacy-docker-group the mode is enforced by the agent only, not at the socket." >&2
	progress "Writing $AGENT_UNIT (--legacy-docker-group)"
	write_agent_unit_legacy || legacy_fail "failed to write haetae-agent.service for --legacy-docker-group"
	progress "Enabling and starting haetae-agent"
	systemctl daemon-reload || legacy_fail "systemctl daemon-reload failed after writing the legacy unit"
	systemctl enable haetae-agent || legacy_fail "systemctl enable haetae-agent failed"
	if ! systemctl restart haetae-agent; then
		legacy_fail "haetae-agent failed to start after --legacy-docker-group"
	fi
	if ! wait_agent_settled; then
		legacy_fail "haetae-agent did not stay active after --legacy-docker-group"
	fi
	rm -f "$PRE_LEGACY_BAK"
	progress "haetae-agent is active"
	echo "Install complete (--legacy-docker-group)."
	exit 0
fi

# Default path: Docker socket proxy. Agent stays out of the docker group.
# (docker group was already required at the start.)
if ! command -v docker >/dev/null 2>&1; then
	echo "warning: Docker is not installed; the agent needs the Docker Engine API socket" >&2
fi

progress "Creating system user haetae-dockerproxy"
if ! getent passwd haetae-dockerproxy >/dev/null 2>&1; then
	useradd --system --no-create-home --shell /usr/sbin/nologin haetae-dockerproxy
fi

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

progress "Waiting for Docker proxy sockets"
if ! wait_proxy_sockets; then
	die "haetae-dockerproxy sockets not ready; leaving agent configuration and docker group unchanged"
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
# FRESH_UNIT is recorded before the switch, and only when no unit file exists.
# A re-run whose unit is already proxy-based has no .pre-proxy backup; copy it
# aside so a later failure restores that working unit instead of deleting it.
if [ ! -f "$AGENT_UNIT" ]; then
	FRESH_UNIT=1
fi
backup_agent_unit_if_needed
if [ "$FRESH_UNIT" -eq 0 ] && [ ! -f "$PRE_PROXY_BAK" ] && grep -q haetae-dockerproxy "$AGENT_UNIT" 2>/dev/null; then
	if ! cp "$AGENT_UNIT" "$PRE_SWITCH_BAK"; then
		rm -f "$PRE_SWITCH_BAK"
		die "failed to save the current proxy haetae-agent.service before switching; left the unit unchanged"
	fi
fi

progress "Writing $AGENT_UNIT"
if ! switch_agent_to_proxy; then
	restore_agent_unit || true
	die "failed to switch haetae-agent to the proxy; previous configuration restored when available and docker group left unchanged"
fi

if ! wait_agent_proxy_ok; then
	restore_agent_unit || true
	die "haetae-agent failed to stay healthy on the proxy; previous configuration restored when available and docker group left unchanged; see: journalctl -u haetae-agent"
fi

progress "haetae-agent is active"

# Only after a verified proxy and a stable agent: drop docker-group membership.
if [ "$WAS_IN_DOCKER" -eq 1 ]; then
	progress "Removing haetae-agent from the docker group"
	if ! gpasswd -d haetae-agent docker; then
		# The proxy unit already settled. Drop the pre-proxy backup so a re-run
		# cannot roll that verified unit back to the old one.
		rm -f "$PRE_PROXY_BAK"
		die "failed to remove haetae-agent from the docker group (proxy and agent are running; retry or run: gpasswd -d haetae-agent docker); removed the pre-proxy backup"
	fi
	progress "Restarting haetae-agent after leaving the docker group"
	if ! systemctl restart haetae-agent; then
		undo_leave_docker_group
		die "haetae-agent restart failed after leaving the docker group; $UNDO_STATE"
	fi
	# Same 30s settle as before the group was removed, including the agent-user check.
	if ! wait_agent_proxy_ok; then
		undo_leave_docker_group
		die "haetae-agent failed to stay healthy after leaving the docker group; $UNDO_STATE; see: journalctl -u haetae-agent"
	fi
fi

if agent_in_docker_group; then
	rm -f "$PRE_PROXY_BAK"
	die "haetae-agent is still in the docker group after install; expected it to be removed; removed the pre-proxy backup"
fi
progress "Confirmed haetae-agent is not in the docker group ($(id -nG haetae-agent 2>/dev/null || echo unknown))"

rm -f "$PRE_PROXY_BAK" "$PRE_SWITCH_BAK"
echo "Install complete."
exit 0

#!/bin/sh
# Install or upgrade a self-hosted Haetae control plane with Docker Compose.
# Usage: curl -fsSL <url> | sh
#    or: sh deploy/install-server.sh
# The default image is pulled from ghcr.io once a release has been published. Until then, or for a
# local build: docker build -t haetae-server:local . && HAETAE_IMAGE=haetae-server:local HAETAE_NO_PULL=1 sh deploy/install-server.sh
set -eu

HAETAE_DIR=${HAETAE_DIR:-/opt/haetae}
HAETAE_IMAGE=${HAETAE_IMAGE:-ghcr.io/alexseymer/haetae-server:latest}
HAETAE_WEB_PORT=${HAETAE_WEB_PORT:-8080}
HAETAE_GATEWAY_PORT=${HAETAE_GATEWAY_PORT:-8443}
COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-haetae}
HAETAE_NO_PULL=${HAETAE_NO_PULL:-}
# Used by --enroll-this-host only.
HAETAE_ADMIN_EMAIL=${HAETAE_ADMIN_EMAIL:-}
HAETAE_ORG_NAME=${HAETAE_ORG_NAME:-My servers}
AGENT_IDENTITY=/var/lib/haetae-agent/identity.json

if [ -z "${HAETAE_HOST:-}" ]; then
	HAETAE_HOST=$(hostname -I 2>/dev/null | awk '{print $1}')
fi
if [ -z "${HAETAE_HOST:-}" ]; then
	HAETAE_HOST=$(hostname)
fi

die() {
	printf '%s\n' "$*" >&2
	exit 1
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "haetae: '$1' is required but was not found"
}

port_in_use() {
	# Prefer ss (no /dev/tcp). If ss is missing, skip the check.
	if ! command -v ss >/dev/null 2>&1; then
		return 1
	fi
	ss -ltnH "sport = :$1" 2>/dev/null | grep -q .
}

# POSIX single-quote for .env values (escape ' as '\'').
env_quote() {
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

# Undo env_quote / Compose single-quoted .env values (including '\'' → ').
env_unquote() {
	v=$1
	case "$v" in
	\'*\')
		v=${v#\'}
		v=${v%\'}
		;;
	esac
	out=
	while [ -n "$v" ]; do
		case "$v" in
		*"'\\''"*)
			out=$out${v%%\'\\\'\'*}
			out=$out\'
			v=${v#*\'\\\'\'}
			;;
		*)
			out=$out$v
			v=
			;;
		esac
	done
	printf '%s' "$out"
}

valid_host() {
	# Hostname labels, IPv4, or IPv6 characters (colons, hex, dots, percent zone).
	case "$1" in
	'' | *[!A-Za-z0-9._:\[\]%-]*) return 1 ;;
	esac
	return 0
}

valid_image() {
	# Docker image reference: registry/name:tag@sha256:… characters only.
	case "$1" in
	'' | *[!A-Za-z0-9._/:@-]*) return 1 ;;
	esac
	return 0
}

valid_port() {
	case "$1" in
	'' | *[!0-9]*) return 1 ;;
	esac
	[ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_project() {
	case "$1" in
	'' | *[!a-z0-9_-]*) return 1 ;;
	esac
	return 0
}

valid_email() {
	# One "@" with text on both sides, and no whitespace, quotes or backslashes:
	# the address goes into a JSON body unescaped.
	case "$1" in
	'' | *[[:space:]]* | *\"* | *\'* | *\\*) return 1 ;;
	@* | *@ | *@*@*) return 1 ;;
	*@*) return 0 ;;
	esac
	return 1
}

valid_host_name() {
	# The rule of internal/hostnames: letters, digits, "." "_" "-"; first a letter or digit; at most 63.
	case "$1" in
	'' | [!A-Za-z0-9]* | *[!A-Za-z0-9._-]*) return 1 ;;
	esac
	[ "${#1}" -le 63 ]
}

# The enrolment response is one line of JSON: {"command":"…","host":…,…}.
# Prints the command with its JSON escapes undone. Encoding a command writes
# only \" and \\ (plus \u0026, \u003c, \u003e for & < > if they ever occur).
enrol_command_from_json() {
	printf '%s' "$1" |
		sed -n 's/.*"command":"\([^"\\]*\(\\.[^"\\]*\)*\)".*/\1/p' |
		sed -e 's/\\u0026/\&/g' -e 's/\\u003c/</g' -e 's/\\u003e/>/g' -e 's/\\"/"/g' -e 's/\\\\/\\/g'
}

# Sends the user to the way out when a step fails after the server is up.
enrol_step_failed() {
	die "haetae: step '$1' failed. The server is running; enrol this host later with the command from \"Add host\"."
}

# Signs in to the server on this machine and enrols this host, the same way
# the "Add host" button does. Uses $password, $host_name and $API. The token
# lives only in shell variables: it is never printed and never in a file.
enrol_host() {
	umask 077
	jar_dir=$(mktemp -d) || enrol_step_failed "create a temporary directory"
	trap 'rm -rf "$jar_dir"' EXIT
	printf '{"email":"%s","password":"%s"}' "$HAETAE_ADMIN_EMAIL" "$password" |
		curl -fsS -k -c "$jar_dir/cookies" -H 'Content-Type: application/json' -H 'X-Haetae-Request: 1' \
			--data-binary @- -o /dev/null "$API/api/login" || enrol_step_failed "sign in"
	body=$(printf '{"name":"%s","ttlHours":1}' "$host_name" |
		curl -fsS -k -b "$jar_dir/cookies" -c "$jar_dir/cookies" -H 'Content-Type: application/json' -H 'X-Haetae-Request: 1' \
			--data-binary @- "$API/api/hosts/enrollment") || enrol_step_failed "create the enrolment token"
	enrol_cmd=$(enrol_command_from_json "$body")
	case "$enrol_cmd" in
	'curl '*) ;;
	*) enrol_step_failed "read the enrolment command" ;;
	esac
	sh -c "$enrol_cmd --mode observe" || enrol_step_failed "enrol this host"
}

# --enroll-this-host: first administrator, then this host, in mode observe.
enroll_this_host() {
	setup_rc=0
	setup_out=$(compose exec -T server /usr/local/bin/haetae-server setup --org "$HAETAE_ORG_NAME" --email "$HAETAE_ADMIN_EMAIL") || setup_rc=$?
	setup_done=
	case "$setup_rc" in
	0) ;;
	3) setup_done=1 ;;
	*) enrol_step_failed "haetae-server setup" ;;
	esac
	password=
	if [ "$setup_rc" = 0 ]; then
		password=$(printf '%s\n' "$setup_out" | sed -n 's/^Password (shown once): //p')
		case "$password" in
		'' | *[!A-Za-z0-9_-]*) enrol_step_failed "haetae-server setup (unexpected output)" ;;
		esac
	fi

	host_name=$(hostname -s 2>/dev/null || true)
	valid_host_name "$host_name" || host_name=this-host
	API="https://127.0.0.1:$HAETAE_WEB_PORT"

	# 1 when the host was asked to be enrolled and was not (exit status for scripts).
	enrol_rc=0
	if [ -e "$AGENT_IDENTITY" ]; then
		echo "This host is already enrolled; nothing to do."
	elif [ -n "$setup_done" ]; then
		echo "Setup was already done, so this host cannot be enrolled without the administrator's password."
		echo "Sign in and use Add host to enrol it."
		enrol_rc=1
	else
		enrol_host
	fi

	if [ -n "$password" ]; then
		pw_line="Password (shown once): $password"
	else
		pw_line="Setup was already done; your existing password is unchanged."
	fi
	printf 'Open %s and sign in as %s.\n%s\nNext: open Hosts → %s → Security to see the first results.\n' \
		"$URL" "$HAETAE_ADMIN_EMAIL" "$pw_line" "$host_name"
	return "$enrol_rc"
}

# Source-only seam for tests of the helpers above.
if [ "${HAETAE_INSTALL_SERVER_SOURCE_ONLY-}" = 1 ]; then
	# shellcheck disable=SC2317
	return 0 2>/dev/null || exit 0
fi

ENROLL_THIS_HOST=
for arg in "$@"; do
	case "$arg" in
	--enroll-this-host) ENROLL_THIS_HOST=1 ;;
	*) die "haetae: unknown option: $arg (the only option is --enroll-this-host)" ;;
	esac
done
if [ -n "$ENROLL_THIS_HOST" ] && ! valid_email "$HAETAE_ADMIN_EMAIL"; then
	die "haetae: --enroll-this-host needs HAETAE_ADMIN_EMAIL set to one email address (one @, no spaces, quotes or backslashes)"
fi

need_cmd docker
docker compose version >/dev/null 2>&1 || die "haetae: 'docker compose' (Compose v2) is required"

valid_host "$HAETAE_HOST" || die "haetae: invalid HAETAE_HOST (hostname or IP characters only)"
valid_image "$HAETAE_IMAGE" || die "haetae: invalid HAETAE_IMAGE (image reference characters only)"
valid_port "$HAETAE_WEB_PORT" || die "haetae: invalid HAETAE_WEB_PORT (integer 1-65535)"
valid_port "$HAETAE_GATEWAY_PORT" || die "haetae: invalid HAETAE_GATEWAY_PORT (integer 1-65535)"
valid_project "$COMPOSE_PROJECT_NAME" || die "haetae: invalid COMPOSE_PROJECT_NAME (lowercase letters, digits, dash, underscore)"

export COMPOSE_PROJECT_NAME
# haetae.env is also read for interpolation so that HAETAE_VULN_DB_URL and
# HAETAE_GATEWAY_NAMES set there override the defaults in compose.yaml.
# (Plain env_file entries cannot override a value in "environment:".)
compose() {
	docker compose --project-directory "$HAETAE_DIR" --env-file "$HAETAE_DIR/.env" --env-file "$HAETAE_DIR/haetae.env" -f "$HAETAE_DIR/compose.yaml" "$@"
}

# Create the user settings file once; never overwrite it (it may hold tokens).
create_user_env() {
	mkdir -p "$HAETAE_DIR"
	if [ -L "$HAETAE_DIR/haetae.env" ]; then
		die "haetae: $HAETAE_DIR/haetae.env must not be a symbolic link"
	fi
	if [ ! -e "$HAETAE_DIR/haetae.env" ]; then
		# Created private from the start (no window at the default umask);
		# the redirect below keeps the mode of the existing file.
		( umask 077 && : >"$HAETAE_DIR/haetae.env" )
		chmod 0600 "$HAETAE_DIR/haetae.env"
		cat >"$HAETAE_DIR/haetae.env" <<'USERENV'
# Haetae server settings. Uncomment and edit, then run: sh install-server.sh
# (or: docker compose up -d in this directory). Keep this file private: it can
# hold tokens. The installer creates it once and never overwrites it.
# One KEY=value per line, no quotes needed.

# Chat: Telegram bot token
# HAETAE_TELEGRAM_TOKEN=
# Chat: Slack bot token (xoxb-...) and app-level token (xapp-..., Socket Mode)
# HAETAE_SLACK_BOT_TOKEN=
# HAETAE_SLACK_APP_TOKEN=
# Chat: email (SMTP server host:port, sender address, login)
# HAETAE_SMTP_ADDR=smtp.example.com:587
# HAETAE_SMTP_FROM=haetae@example.com
# HAETAE_SMTP_USER=
# HAETAE_SMTP_PASS=
# HAETAE_SMTP_INSECURE=1 allows plain-text SMTP (testing only)
# Chat: Signal (optional compose profile "signal"; see docs/guides/signal.md)
# HAETAE_SIGNAL_URL=http://signal:8080/api/v1/rpc
# HAETAE_SIGNAL_ACCOUNT=+15551234567

# AI provider (without these only rule-based alerts run)
# HAETAE_AI_PROVIDER=
# HAETAE_AI_BASE_URL=
# HAETAE_AI_MODEL=
# HAETAE_AI_API_KEY=
# Example, OpenRouter (any OpenAI-compatible hosted service works the same way):
#   HAETAE_AI_PROVIDER=openai
#   HAETAE_AI_BASE_URL=https://openrouter.ai/api/v1
#   HAETAE_AI_MODEL=vendor/model   (the id as OpenRouter lists it; it must support tool calling)
#   HAETAE_AI_API_KEY=your-key
# Then use Settings, AI operator, Test connection.

# Web TLS: your own certificate and key (paths inside the container)
# HAETAE_WEB_TLS_CERT=
# HAETAE_WEB_TLS_KEY=
# Reverse proxies (addresses or CIDRs) whose X-Forwarded-For is trusted
# HAETAE_TRUSTED_PROXIES=

# Vulnerability database listing URL (default: Anchore; "off" disables downloads)
# HAETAE_VULN_DB_URL=
# Extra names for the gateway certificate (default: HAETAE_HOST)
# HAETAE_GATEWAY_NAMES=
USERENV
		printf 'haetae: created %s/haetae.env for your settings (chat, AI, TLS); it is kept on upgrades.\n' "$HAETAE_DIR"
	fi
	chmod 0600 "$HAETAE_DIR/haetae.env"
}

create_user_env

# Refuse foreign listeners; our own stack may already hold the ports on upgrade.
already=
if [ -f "$HAETAE_DIR/compose.yaml" ]; then
	already=$(compose ps -q 2>/dev/null || true)
fi
if [ -z "$already" ]; then
	if port_in_use "$HAETAE_WEB_PORT"; then
		die "haetae: port $HAETAE_WEB_PORT is already in use"
	fi
	if port_in_use "$HAETAE_GATEWAY_PORT"; then
		die "haetae: port $HAETAE_GATEWAY_PORT is already in use"
	fi
fi

mkdir -p "$HAETAE_DIR"

# Keep the heredoc identical to deploy/compose.yaml (tested).
cat >"$HAETAE_DIR/compose.yaml" <<'COMPOSE'
services:
  db:
    image: postgres:17-alpine@sha256:eee6c6e1b0894fa4fe0075eb054af9fd1cf39a35321c2d4110626cfe506411fb
    environment:
      POSTGRES_PASSWORD: ${HAETAE_DB_PASSWORD:?HAETAE_DB_PASSWORD is required}
      POSTGRES_DB: haetae
      POSTGRES_USER: haetae
    volumes:
      - db:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U haetae -d haetae"]
      interval: 5s
      timeout: 5s
      retries: 10
    restart: unless-stopped
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - SETUID
      - SETGID
      - DAC_OVERRIDE
      - FOWNER
    security_opt:
      - no-new-privileges:true
    networks:
      - backend
  server:
    image: ${HAETAE_IMAGE:?HAETAE_IMAGE is required}
    depends_on:
      db:
        condition: service_healthy
    restart: unless-stopped
    env_file:
      - haetae.env
    environment:
      HAETAE_DATABASE_URL: postgres://haetae:${HAETAE_DB_PASSWORD:?HAETAE_DB_PASSWORD is required}@db:5432/haetae?sslmode=disable
      HAETAE_WEB_ADDR: ":8080"
      HAETAE_GATEWAY_ADDR: ":8443"
      HAETAE_WEB_URL: https://${HAETAE_HOST:?HAETAE_HOST is required}:${HAETAE_WEB_PORT:?HAETAE_WEB_PORT is required}
      HAETAE_GATEWAY_URL: https://${HAETAE_HOST:?HAETAE_HOST is required}:${HAETAE_GATEWAY_PORT:?HAETAE_GATEWAY_PORT is required}
      HAETAE_GATEWAY_NAMES: ${HAETAE_GATEWAY_NAMES:-${HAETAE_HOST:?HAETAE_HOST is required}}
      HAETAE_VULN_DB_URL: ${HAETAE_VULN_DB_URL:-https://grype.anchore.io/databases/v6/latest.json}
    ports:
      - "${HAETAE_WEB_PORT:?HAETAE_WEB_PORT is required}:8080"
      - "${HAETAE_GATEWAY_PORT:?HAETAE_GATEWAY_PORT is required}:8443"
    volumes:
      - data:/var/lib/haetae
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    networks:
      - backend
      - signal
  # Optional Signal add-on (JSON-RPC HTTP). Not started by default.
  # Enable: docker compose --profile signal up -d
  # Then set HAETAE_SIGNAL_URL=http://signal:8080/api/v1/rpc in haetae.env
  # (and HAETAE_SIGNAL_ACCOUNT after you register or link a number). See docs/guides/signal.md.
  signal:
    profiles: ["signal"]
    image: ghcr.io/asamk/signal-cli:0.14.11-native@sha256:39ce1b736bf745eb88251b95a086e0d548ad89cfec84792d02e7753becd7d065
    command: ["daemon", "--http=0.0.0.0:8080"]
    volumes:
      - signal:/var/lib/signal-cli
    restart: unless-stopped
    mem_limit: 512m
    cpus: "1.0"
    pids_limit: 256
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    networks:
      - signal
    # No ports: reachable only on the signal Compose network as http://signal:8080
    # Not internal: signal-cli needs egress to Signal servers.

volumes:
  db:
  data:
  signal:

networks:
  backend:
  signal:
COMPOSE

ENV_FILE="$HAETAE_DIR/.env"
if [ -f "$ENV_FILE" ]; then
	# Keep the password generated on first run; refresh the other settings.
	raw=$(awk -F= '/^HAETAE_DB_PASSWORD=/{print substr($0, index($0,"=")+1); exit}' "$ENV_FILE")
	HAETAE_DB_PASSWORD=$(env_unquote "$raw")
	[ -n "$HAETAE_DB_PASSWORD" ] || die "haetae: corrupt .env: HAETAE_DB_PASSWORD missing"
else
	HAETAE_DB_PASSWORD=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 32)
	[ "${#HAETAE_DB_PASSWORD}" -eq 32 ] || die "haetae: failed to generate database password"
fi

umask 077
{
	printf 'HAETAE_IMAGE=%s\n' "$(env_quote "$HAETAE_IMAGE")"
	printf 'HAETAE_HOST=%s\n' "$(env_quote "$HAETAE_HOST")"
	printf 'HAETAE_WEB_PORT=%s\n' "$(env_quote "$HAETAE_WEB_PORT")"
	printf 'HAETAE_GATEWAY_PORT=%s\n' "$(env_quote "$HAETAE_GATEWAY_PORT")"
	printf 'HAETAE_DB_PASSWORD=%s\n' "$(env_quote "$HAETAE_DB_PASSWORD")"
} >"$ENV_FILE"
chmod 0600 "$ENV_FILE"

if [ "$HAETAE_NO_PULL" != "1" ]; then
	compose pull
fi
compose up -d

# Wait up to 180s for the server container to become healthy.
i=0
while [ "$i" -lt 180 ]; do
	cid=$(compose ps -q server 2>/dev/null || true)
	if [ -n "$cid" ]; then
		status=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || true)
		if [ "$status" = "healthy" ]; then
			break
		fi
		if [ "$status" = "exited" ] || [ "$status" = "dead" ]; then
			compose logs server >&2 || true
			die "haetae: server container stopped unexpectedly ($status)"
		fi
	fi
	i=$((i + 1))
	sleep 1
done
if [ "$i" -ge 180 ]; then
	compose logs >&2 || true
	die "haetae: timed out waiting for the server to become healthy"
fi

URL="https://${HAETAE_HOST}:${HAETAE_WEB_PORT}"
if [ -n "$ENROLL_THIS_HOST" ]; then
	enroll_this_host
	exit 0
fi
SETUP_CODE=""
if code=$(compose exec -T server /usr/local/bin/haetae-server setup-code 2>/dev/null); then
	SETUP_CODE=$(printf '%s' "$code" | tr -d '\r\n')
fi

cat <<EOF

Haetae is ready.

  URL:        $URL
EOF
if [ -n "$SETUP_CODE" ]; then
	cat <<EOF
  Setup code: $SETUP_CODE

Open the URL in a browser and enter the setup code to create the first
administrator. The browser will warn about the certificate because it is
issued by the server's own CA (unless you supply your own; see
docs/getting-started/install-the-server.md).
EOF
else
	cat <<EOF

Setup is already done. Open the URL to sign in.
The browser will warn about the certificate because it is issued by the
server's own CA (unless you supply your own; see docs/getting-started/install-the-server.md).
EOF
fi

cat <<EOF

Files are in $HAETAE_DIR (compose.yaml, .env and haetae.env for your settings).
EOF

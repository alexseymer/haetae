# Environment variables

Settings for the Haetae server go into `/opt/haetae/haetae.env`, one `KEY=value` per line. Apply them by running the installer again or with `docker compose up -d` in `/opt/haetae`. Settings for the installer are given in front of the command, as in `sudo HAETAE_HOST=haetae.example.com sh install-server.sh`.

## When you install

`HAETAE_IMAGE` is the server image to use; until a published image exists, set it to the one you built, such as `haetae-server:local`. `HAETAE_NO_PULL=1` tells the installer not to download the image. `HAETAE_HOST` is the name or address your hosts use to reach the server, and it goes into the server's certificate; by default the installer takes the machine's first address. `HAETAE_WEB_PORT` and `HAETAE_GATEWAY_PORT` change the ports 8080 and 8443. `HAETAE_DIR` changes the install folder from `/opt/haetae`. `COMPOSE_PROJECT_NAME` changes the Compose project name from `haetae`.

## Web address and certificate

`HAETAE_WEB_URL` is the address people type to open the interface, and it is shown in enrollment commands. `HAETAE_PUBLIC_URL` is the address used for links in chat and email messages; it defaults to `HAETAE_WEB_URL`. `HAETAE_WEB_TLS_CERT` and `HAETAE_WEB_TLS_KEY` are the paths of your own certificate and key; set both or neither. `HAETAE_TRUSTED_PROXIES` lists the addresses of reverse proxies whose forwarded client address may be believed. `HAETAE_GATEWAY_NAMES` is a comma-separated list of names or addresses for the server's certificates and defaults to `HAETAE_HOST`.

## Chat

`HAETAE_TELEGRAM_TOKEN` is the token of your Telegram bot. `HAETAE_SLACK_APP_TOKEN` and `HAETAE_SLACK_BOT_TOKEN` are the two Slack tokens, and both are required. `HAETAE_SMTP_ADDR` is the mail server as `host:port`, `HAETAE_SMTP_FROM` the sender address, and `HAETAE_SMTP_USER` and `HAETAE_SMTP_PASS` the optional login. `HAETAE_SIGNAL_URL` is the JSON-RPC HTTP address of `signal-cli` (with the optional Compose profile `signal`, use `http://signal:8080/api/v1/rpc`; see [Signal](../guides/signal)). `HAETAE_SIGNAL_ACCOUNT` is the local Signal number or ACI to use after you register or link; required when signal-cli has more than one local account, and recommended even with one. `HAETAE_CHAT_SECRET` is an optional secret for signing buttons, at least 32 bytes; if you leave it out, one is created and stored. `HAETAE_WEBHOOK_URL` and `HAETAE_WEBHOOK_SECRET` turn on the webhook channel: the HTTPS address that receives each message as signed JSON, and the secret that signs it, at least 32 bytes. Set both or neither. `HAETAE_NTFY_URL` and `HAETAE_NTFY_TOPIC` turn on the ntfy channel: the server address (HTTPS, or HTTP for a loopback host) and the topic name. Set both or neither. `HAETAE_NTFY_TOKEN` is an optional access token for a protected topic; it needs the URL and the topic. The server refuses to start when a pair is incomplete, the webhook secret is too short, or a URL is not allowed (the webhook URL must be HTTPS). The webhook and ntfy channels are per organisation and do not link to a person; they never receive approval buttons. See [Webhook and ntfy](../guides/webhook-and-ntfy).

## AI operator

`HAETAE_AI_PROVIDER` is `anthropic`, `openai` or `local`; empty or `off` switches the AI off. `HAETAE_AI_MODEL` is the model name. `HAETAE_AI_API_KEY` is the key for the provider. `HAETAE_AI_BASE_URL` is the provider's address; it is optional for `anthropic` and `openai`, required for `local`, and must use `https` except for a local model.

Per-organisation AI settings (enable, Autonomy level, daily token cap, and whether the daily Digest is posted) are changed with `GET` / `PUT /api/settings/operator` (administrators only). On `PUT`, `aiEnabled`, `autonomy`, `dailyTokenCap` and `aiDigestEnabled` are all required.

## Vulnerability database

`HAETAE_VULN_DB_URL` is where the server looks for the vulnerability database; the installed stack points it at the public list, and `off` stops all downloads. `HAETAE_VULN_DB_DIR` is the folder where it is stored.

`HAETAE_VULN_KEV_URL` is the address of a known-exploited catalogue, for example `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`. Unset means no request: the server does not download a catalogue and does not start a check. Set, the server fetches that file once a day. What leaves the server is a plain GET of that URL; the request carries no CVE ids, no host data and no credentials. The address must be https, with a host and no username or password, or the server refuses to start; http is accepted only for localhost and 127.0.0.1. A failed fetch keeps the last good catalogue and is never treated as an empty one. Until a catalogue has been loaded, the API reports `knownExploited` as `null` (unknown), not `false`.

## Retention

These variables set how many days the server keeps the telemetry it collected. Each takes a whole number of days from 1 to 3650; an invalid value stops the server from starting. `HAETAE_RETENTION_LOGS_DAYS` keeps stored log events (default 30). `HAETAE_RETENTION_LOG_TEMPLATES_DAYS` keeps the log templates that the operator relies on until they have not been seen for that many days (default 90). `HAETAE_RETENTION_METRICS_1M_DAYS` keeps the one-minute metric rollups (default 30), and `HAETAE_RETENTION_METRICS_1H_DAYS` the one-hour rollups (default 395); the one-hour value may not be shorter than the one-minute value. `HAETAE_RETENTION_OUTBOUND_DAYS` keeps the recorded outbound connections (default 30). Raw metrics are kept for 48 hours in every case, because the rollups depend on them.

Retention never deletes the audit log, never touches a Host's volumes or containers, and is not an operator action.

## On a host (the agent)

`HAETAE_AGENT_DOCKER_SOCKET` is the Unix socket path for the agent's own Docker Engine client (`--docker-socket`). The default is `/var/run/docker.sock` so a host without the socket proxy keeps working; the installer sets it to `/run/haetae/agent.sock` when the proxy is installed. The path must be absolute and clean, and it may contain only letters, digits, `.`, `_`, `/` and `-`. `HAETAE_AGENT_INVENTORY_DOCKER_SOCKET` is passed to `haetae-inventory` as `--docker-socket` (`--inventory-docker-socket`); it defaults to the agent's socket. `HAETAE_AGENT_DEPLOY_DOCKER_HOST` is set as `DOCKER_HOST` for the `docker` / `docker compose` commands used by deploy and ingress (`--deploy-docker-host`). It must be `unix://` plus a socket path of that same shape (for example `unix:///run/haetae/deploy.sock`); when unset, the CLI behaves as today. Flags win over these environment variables; the environment wins over the defaults. A variable or flag that is set but empty is an error at start: the agent does not treat it as unset and does not fall back to the default.

When the agent socket is a path other than `/var/run/docker.sock` and `HAETAE_AGENT_DEPLOY_DOCKER_HOST` or `HAETAE_AGENT_INVENTORY_DOCKER_SOCKET` is unset, the agent logs one warning at start naming each missing setting. An unset deploy host leaves deploy and ingress inheriting `DOCKER_HOST` from the agent process, or the Docker CLI's default socket. An unset inventory socket makes the inventory helper use the agent socket, whose proxy profile refuses calls that socket does not allow. Setting either value removes it from that warning. The defaults themselves are unchanged.

`HAETAE_AGENT_IMAGECHECK` controls the agent's daily registry check of running images. Unset, the agent asks the registry for each image's current digest once a day, at most 200 lookups a round. Set to `off`, the agent makes no registry request at all and logs `image check disabled`; scheduled pulls are not affected. A round that the registry answers with HTTP 429 stops there; images the check could not look up are reported as "could not check", never as unchanged.

`HAETAE_INVENTORY_MEM` is how much memory the scanning helper may use, 256 MiB by default, and accepts suffixes like `640M`. `HAETAE_INVENTORY_TIMEOUT` is how long one scan may run, ten minutes by default. Set both in a systemd override for `haetae-agent`. `HAETAE_SKIP_SYSTEMD=1` makes the host installer install and enroll but not create the service.

With the default install, the agent talks to Docker through `haetae-dockerproxy`. The unit sets `HAETAE_AGENT_DOCKER_SOCKET` (agent client, default `/run/haetae/agent.sock`), `HAETAE_AGENT_INVENTORY_DOCKER_SOCKET` (inventory helper, default `/run/haetae/inventory.sock`), and `HAETAE_AGENT_DEPLOY_DOCKER_HOST` (deploy and ingress CLI, default `unix:///run/haetae/deploy.sock`). The proxy itself accepts `HAETAE_DOCKERPROXY_UPSTREAM`, `HAETAE_DOCKERPROXY_RUNTIME_DIR` and `HAETAE_DOCKERPROXY_GROUP` (see ADR 0003). Append `--legacy-docker-group` to the host install command to skip the proxy and keep the agent in the `docker` group.

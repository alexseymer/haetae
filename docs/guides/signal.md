# Signal (optional)

Signal is an optional chat channel. The default self-hosted stack does not start it. You enable an optional Compose profile that runs [signal-cli](https://github.com/AsamK/signal-cli) as a JSON-RPC HTTP service on the internal Compose network, then point the Haetae server at that address.

Web chat, Telegram, Slack and email do not need this profile.

## Enable the profile

On the machine that runs Haetae (`/opt/haetae` by default):

```sh
cd /opt/haetae
docker compose --profile signal up -d
```

The `signal` service has no published host port. Only containers on the `signal` Compose network (shared with `server`) can reach it; it does not join the database network.

In `/opt/haetae/haetae.env` set:

```
HAETAE_SIGNAL_URL=http://signal:8080/api/v1/rpc
```

After you register or link a Signal number (next section), set `HAETAE_SIGNAL_ACCOUNT` to that number (or ACI). Always set it when signal-cli has more than one local account; setting it with a single account is recommended so every RPC targets the right one:

```
HAETAE_SIGNAL_ACCOUNT=+15551234567
```

Use your real E.164 number. Apply the settings:

```sh
docker compose --profile signal up -d
```

or run the installer again. The server log at start should list `signal` among the chat channels.

## Call the JSON-RPC API

Because signal-cli is not published on the host, call it from a short-lived container on the `signal` Compose network. From `/opt/haetae`:

```sh
SIGNAL_NET=$(docker inspect -f '{{range $k, $_ := .NetworkSettings.Networks}}{{$k}}{{end}}' "$(docker compose --profile signal ps -q signal)")

rpc() {
  docker run --rm --network "$SIGNAL_NET" \
    curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69 \
    -sS -H 'Content-Type: application/json' \
    -d "$1" \
    http://signal:8080/api/v1/rpc
}
```

## Register or link a Signal account

signal-cli needs a Signal account before Haetae can send or receive. Prefer linking as a secondary device so your phone stays the primary.

### Link as a secondary device

```sh
rpc '{"jsonrpc":"2.0","method":"startLink","id":1}'
```

The result includes a `deviceLinkUri` (`sgnl://...`). Show that URI as a QR code, then in the Signal app open **Linked devices** and scan it. Finish with (paste the same URI):

```sh
rpc '{"jsonrpc":"2.0","method":"finishLink","id":2,"params":{"deviceLinkUri":"URI","deviceName":"haetae"}}'
```

List local accounts and set `HAETAE_SIGNAL_ACCOUNT` to the `number` (or `aci` if there is no number):

```sh
rpc '{"jsonrpc":"2.0","method":"listAccounts","id":3}'
```

### Register a new number

Only if you have a spare number and accept Signal's registration rules (SMS or voice verification; a captcha may be required). `register` and `verify` are CLI-only, so stop the daemon first:

```sh
cd /opt/haetae
docker compose --profile signal stop signal
docker compose --profile signal run --rm --no-deps --entrypoint /usr/bin/signal-cli signal \
  --config=/var/lib/signal-cli -a +15551234567 register
docker compose --profile signal run --rm --no-deps --entrypoint /usr/bin/signal-cli signal \
  --config=/var/lib/signal-cli -a +15551234567 verify CODE
docker compose --profile signal start signal
```

Then set `HAETAE_SIGNAL_ACCOUNT=+15551234567` and restart so the server reloads `haetae.env`.

Account data lives in the Compose volume `signal`. Include that volume in backups if you want to keep the link.

## Link your Haetae chat account

1. Open **Settings**, **Chat channels**, and press **Link Signal**.
2. Copy the one-time code (it expires after 10 minutes).
3. In Signal, message the Haetae contact (the number or linked device you set up with signal-cli) with `/link CODE`.
4. You should get a confirmation. Incidents and the daily **Briefing** then go to that linked account.

Signal has no action buttons. Incident messages end with a short reference; reply with `later`, `mute` or `ack` and that reference, for example `ack 3f9a1c2b`. Signal accounts cannot approve operator proposals; do that in the web interface or another channel.

## What it does not do

- It does not start with the default install. Without the `signal` profile and `HAETAE_SIGNAL_URL`, the Signal channel stays off and makes no network calls.
- It does not publish signal-cli on the host network. Do not add a `ports:` mapping unless you know you need one and have protected it.
- It does not replace Telegram, Slack, email or web chat.
- It does not let Signal accounts press **Approve** / **Decline** on operator proposals.
- A live end-to-end run still needs a real Signal account and phone number; that is outside automated tests.

More on linking and replies: [Connect a chat channel](../getting-started/connect-chat) and [Chat commands](./chat-commands).

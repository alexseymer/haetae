# Webhook and ntfy

Two optional channels send Haetae messages to a destination outside the chat apps: a **webhook**, which posts each message as signed JSON to an address you run, and **ntfy**, which publishes each message to a topic on an [ntfy](https://ntfy.sh) server. Both are set up with environment variables on the server; see [Environment variables](../reference/environment-variables#chat).

They belong to the organisation, not to a person. Nobody links an account to them, and they never receive approval buttons, so a receiver cannot approve or reject anything through them. Act in Haetae itself.

## What is sent

Each webhook or ntfy message has the same text as the chat message that goes to the other channels, with the same escaping. Haetae sends the messages it sends to chat: incidents, the daily briefing, the digest and answers. Log text appears only as far as the chat message already contains it.

## Turn them on

Set the variables in `haetae.env` and restart the server (see [Install the server](../getting-started/install-the-server)):

```
HAETAE_WEBHOOK_URL=https://hooks.example.com/haetae
HAETAE_WEBHOOK_SECRET=<at least 32 random bytes>

HAETAE_NTFY_URL=https://ntfy.example.com
HAETAE_NTFY_TOPIC=haetae-alerts
HAETAE_NTFY_TOKEN=<optional access token>
```

Set the webhook URL and secret together, or neither; the ntfy URL and topic together, or neither. The server refuses to start, and says which setting is wrong, when a pair is incomplete, the secret is shorter than 32 bytes, or the webhook URL is not HTTPS. The server log shows `webhook channel on` or `ntfy channel on` when a channel starts. It never prints the URL, the secret or the token.

To make a random secret:

```sh
openssl rand -base64 32
```

## Webhook

Haetae sends a `POST` with `Content-Type: application/json` and this body:

| Field | Meaning |
|---|---|
| `version` | Format version of the payload. `1` today. |
| `message_id` | Unique id of the message. Use it to ignore a repeat. |
| `org_id` | The organisation the message belongs to. |
| `kind` | `incident`, `briefing`, `digest`, `answer` or `text`. |
| `text` | The message text, as in chat. |
| `created_at` | When the message was created, in UTC (RFC 3339). |

Two headers prove where the request came from:

| Header | Value |
|---|---|
| `X-Haetae-Timestamp` | Unix time in seconds when Haetae sent the request. |
| `X-Haetae-Signature` | `sha256=<hex>`, the HMAC-SHA256 of the timestamp, a dot and the exact request body, with your secret as the key. |

A receiver should:

1. Compute the HMAC over `TIMESTAMP.` followed by the raw body bytes, exactly as received.
2. Compare it with the part of `X-Haetae-Signature` after `sha256=`, in constant time.
3. Refuse a timestamp that is too far from its own clock, if you want to block replays. Haetae does not set a window for you.

Haetae retries a delivery that fails (any non-2xx answer or a network error), up to eight times, so the same `message_id` can arrive more than once. Answer with a 2xx status once you have accepted the message.

### Verify a request in shell

Save the raw body to `body.json` (for example, from your receiver's log or a test), and set `SECRET` to your secret and `SIG_HEADER` to the value of `X-Haetae-Signature`:

```sh
TS="1767225600"                       # the X-Haetae-Timestamp value
printf '%s.' "$TS" > signed.txt
cat body.json >> signed.txt           # the raw body, byte for byte
EXPECTED="sha256=$(openssl dgst -sha256 -hmac "$SECRET" signed.txt | sed 's/^.* //')"
if [ "$EXPECTED" = "$SIG_HEADER" ]; then echo "signature ok"; else echo "signature MISMATCH"; fi
rm -f signed.txt
```

Use this for checking by hand. A receiver in production should compare in constant time with its language's HMAC library.

A mismatch usually means the body changed on the way (for example, a proxy re-formatted the JSON) or the secret differs. Check the raw body first.

## ntfy

Haetae publishes each message as a plain-text `POST` to `HAETAE_NTFY_URL` with the topic name at the end of the path, for example `https://ntfy.example.com/haetae-alerts`. Each message carries these headers:

- `Title: Haetae`
- `Tags: haetae`
- `Priority: high` for an incident, `default` for the others.
- `Authorization: Bearer <token>` only when you set `HAETAE_NTFY_TOKEN`.

The message body is the message text. ntfy limits the size of a message, so a very long text is shortened at the end.

Anyone who can read the topic reads the alerts. Choose a topic name that is hard to guess, and on a server that lets anyone read a topic, protect it with a token (`HAETAE_NTFY_TOKEN`) and access rules on the ntfy server. Haetae never writes the token to the log.

## Related

- [Environment variables](../reference/environment-variables#chat): every chat setting.
- [Alerts and incidents](./alerts-and-incidents): what the messages mean.

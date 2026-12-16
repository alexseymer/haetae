# MCP

`haetae-mcp` is a separate program that speaks [MCP](https://modelcontextprotocol.io) over standard input and output. It offers read-only tools that call the Haetae HTTP API with a token of scope `read`. It has no database access and no connection to an agent.

It is read-only. Every tool sends `GET` and nothing else. There is no tool that restarts a container, deploys a Stack, mutes an Alert or changes a setting. A wider token scope does not add a write: this program has no write tool. Create a token with scope `read` and use that.

`make build` writes the binary to `bin/haetae-mcp`, next to the other programs.

## Create a read token

An administrator creates the token. The secret is shown once and is not shown again. It starts with `hae_`.

In Settings, open **API tokens**. Enter a name, choose scope `read`, and a lifetime from 1 to 90 days. Leave the lifetime empty for 30 days. Copy the secret from the field that says it is shown once.

The same operation is [`POST /api/tokens`](../reference/api), while signed in as an administrator in the browser. A token cannot create a token, so this call uses the browser session and the CSRF header `X-Haetae-Request: 1`. The body is:

```json
{"name":"mcp","scope":"read","ttlDays":30}
```

The response is `201`. The field `token` is the secret, and it appears only in that response.

## Environment

Set these for the process. A missing or invalid value makes `haetae-mcp` exit 2 and print the reason on stderr. The token is never printed and never put in an error message.

| Variable | Meaning |
|---|---|
| `HAETAE_URL` | Origin of the Haetae server, for example `https://haetae.example.com`. It must be `https`. `http` is accepted only when the host is `localhost` or `127.0.0.1`, so a server on this machine can be used without TLS. Any other `http` URL is refused. No username, password, path, query or fragment. |
| `HAETAE_TOKEN` | The read token. It must start with `hae_`. |
| `HAETAE_CA_FILE` | Optional. PEM file of the self-hosted internal CA. Those certificates are added to the system roots. Certificate checks stay on. |

Requests time out after 30 seconds. A response body larger than 1 MiB is a tool error, `response too large`. A `403` from the server (the token's scope was refused) is a tool error whose text is the server's `error` field.

## Client configuration

An MCP client starts the program as a command and passes the environment. It does not open a port. For example:

```json
{
  "mcpServers": {
    "haetae": {
      "command": "haetae-mcp",
      "env": {
        "HAETAE_URL": "https://haetae.example.com",
        "HAETAE_TOKEN": "hae_…",
        "HAETAE_CA_FILE": "/etc/haetae/ca.pem"
      }
    }
  }
}
```

Leave out `HAETAE_CA_FILE` when the server's certificate is already trusted. Put the real token only in the client configuration, not in a shell history if you can avoid it.

## Tools

Each tool returns the response body as text. `host_id` is a UUID; a value that is not a UUID is rejected before any request. `since` is optional and must be RFC 3339 when it is set. It is sent as the query parameter `since`.

| Tool | Arguments | Request |
|---|---|---|
| `list_hosts` | none | `GET /api/hosts` |
| `get_host` | `host_id` | `GET /api/hosts/{id}` |
| `list_incidents` | none | `GET /api/incidents` |
| `list_alerts` | none | `GET /api/alerts` |
| `get_changes` | `host_id`, optional `since` | `GET /api/hosts/{id}/changes` |
| `list_image_updates` | `host_id` | `GET /api/hosts/{id}/image-updates` |

`list_hosts` lists enrolled Hosts. `get_host` returns one Host. `list_incidents` lists Incidents. `list_alerts` lists Alerts, which keep working when the AI is unreachable. `get_changes` compares a Host's snapshot with its state now. `list_image_updates` lists image-update decisions for the containers on a Host.

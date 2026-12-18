# Haetae (working name): One-Page Spec

Oct 23, 2026 · @alex

Haetae is an AI operator that watches your Docker servers and reports back in chat, inside one tool that also deploys apps and includes the metrics, alerts and security scanning small teams otherwise run as a separate stack. Free self-hosted (AGPL-3.0) and hosted. Details for every point are in the full spec (appendix).

## Who the user is

A solo developer or a team of 2 to 10 running 2 to 20 Linux servers with Docker Compose, without Kubernetes or an ops person. They deploy to those servers themselves (from Git, from a `compose.yaml` or by hand) and today either run a separate monitoring and scanning stack next to that, or run none. They want to work on their own product, not on running Docker.

Three things make a team this user, and not a team that another kind of tool serves better:

- **They accept a small agent on each server.** It only connects outward and opens no port. They accept it because they want the servers watched all the time, with a record of what changed and the evidence for it, not a check that runs only when someone asks.
- **They want one tool** that deploys, monitors, scans and talks to them in chat. They do not want to build an alerting stack first and put an assistant on top of it.
- **They keep their own servers and their own Compose files.** They want help watching and running them, not a platform that hosts their apps, databases and domains for them.

Not this user, so that the roadmap does not drift toward them:

- A single homelab server where nothing may run on the host and a check runs only when asked.
- A team that already runs an alerting stack (Alertmanager, Grafana and the like) and wants only an explanation of its alerts.
- A team that wants a platform to host many apps with their databases and domains from one UI.
- Kubernetes or Swarm, and organisations that need SAML or SCIM first. Both are already under Out of scope.

[How Haetae compares](https://github.com/alexseymer/haetae/blob/main/docs/concepts/comparison.md) says where another tool is the better pick, with a source for each statement.

## Exact input

1. **Enroll a server:** run one command with a single-use token.
2. **Deploy:** a Git repo and branch, or a pasted `compose.yaml`, plus a target host and an optional domain.
3. **Talk to the operator:** choose a chat channel (Telegram, Signal, Slack, email or web) and an autonomy level (report only by default), then ask questions in plain language.

```text
$ curl -fsSL <install-url> | sh -s -- --token T-8f2a        # enroll hel1-prod
Deploy: github.com/acme/shop  branch main  domain shop.example.com
You: Haetae, why was shop slow at lunchtime?
```

## Exact output

- **Servers and stacks:** status, versions, ports, restarts, and CPU, memory, disk and network metrics, all on by default.
- **Deploy result** within 60 seconds: the HTTPS address, or the failing step with the raw error; build log and one-click rollback.
- **Operator messages** in chat: incident reports, a daily briefing, security reports and answers, each with linked evidence.
- **Security findings** per running container: software with versions, CVE, severity and fixed version, plus misconfigurations (exposed ports, mounted Docker socket, root user, expiring certificates).

```text
08:00 briefing, 3 hosts, 24 containers, all running. 1 thing needs you:
  api on hel1-prod: openssl 3.0.8, critical CVE, fixed in 3.0.13.   [Update and redeploy] [Later] [Mute 30 days]
Haetae: shop was slow 12:10 to 12:40. The database sat at 94% of its memory limit after deploy 3f9c2a1.   [logs] [chart]
```

## Done correctly

1. A server shows online within 30 seconds of enrollment with no inbound port, and its metrics appear within 2 minutes.
2. A push to the branch deploys within 30 seconds to an HTTPS address; a failed deploy leaves the previous version running.
3. A high-severity event reaches the user's chat within 60 seconds; a quiet day produces one short briefing.
4. Every operator statement links to evidence; when the data shows no cause, it says "cause not found".
5. Warnings, errors and fatal lines always reach the AI; identical lines are merged with a count, and routine info and debug patterns, once judged green, are skipped (target: 95% of lines never sent).
6. With a non-local AI, personal data and secrets are removed on the host first; if that fails, nothing is sent.
7. The operator acts only at the autonomy level set (see "Autonomy levels"), never deletes data, treats logs as untrusted text, and accepts chat approvals only from verified accounts.
8. The software in every running container is inventoried on deploy and start and rescanned daily, and its outbound connections are watched; a failed scan shows "scan failed", never "no vulnerabilities"; a new advisory affecting a running container alerts within 15 minutes (target), and freshly published image versions wait 48 hours before auto-pulling unless they carry a verified critical fix.
9. If the AI is unreachable or capped, rule-based alerts for crashes, metrics and new CVEs keep working.
10. The agent on each server uses under 50 MB RAM and reconnects by itself after a reboot or lost connection.
11. Self-hosted: a working login within 5 minutes of one command, every feature included, no data sent to us. Hosted: raw logs stay on the customer's server.

## Autonomy levels

The organisation sets one level. The local cap on a host's agent can lower it, and the lowest value wins. With the AI off, the level in effect is report.

1. **Report** (default): answers and explains; never proposes or runs an action.
2. **Suggest**: may propose an action; an administrator approves each proposal from a verified account.
3. **Act**: may run safe actions on its own; every action is recorded with its origin, reason and evidence.

There is exactly one action: restarting a container that is stopped, restarting or unhealthy, at most three times per container per hour, and never Haetae's own ingress container or the agent. A proposal expires after 24 hours. The operator itself never deletes data, deploys, runs commands or changes settings; commands the user starts are not affected by the level. The server and the agent each enforce the level on their own.

Retention prunes only telemetry the server collected (the retention settings in the environment variables reference); it never prunes the audit log, never touches a Host's volumes or containers, and is not an operator action.

## Out of scope

Kubernetes, Swarm, Nixpacks and buildpacks, preview deployments, running backups (backup checks only), SAML and SCIM, mobile apps. Planned later: a local decision model (Laya) as a cheap first stage for log labeling and privacy filtering, then SAML and SCIM and optional backups.

## Business model

Self-hosted is free and unlimited under AGPL-3.0. Revenue comes from the hosted service (starting point to test: $15 for 3 hosts, AI included up to a cap) and paid support. All timing and resource figures are targets to validate. The name Haetae still needs trademark clearance (software classes 9 and 42) and a domain.

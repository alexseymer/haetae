# How Haetae compares

This page says who each tool is for, where Haetae is heavier, and where another tool is the better pick. Every statement about another product has a source and the date we checked it. We did not find a feature on the pages we read; that is not the same as saying the product lacks it, so we write "we did not find" for those.

Haetae's own column only states things that the [claims table in the README](https://github.com/alexseymer/haetae#what-the-promise-rests-on) checks with a test. A dash (—) means that table does not state it.

<!-- compare:start -->
| | Portainer | homebutler | Haetae |
|---|---|---|---|
| What it is | A container management UI ([source](https://github.com/portainer/portainer), checked 2026-12-15) | Tells you what changed on your server, only what is worth telling; a single Go binary with no database ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | — |
| Platforms | Docker, Swarm, Podman, Kubernetes and ACI ([source](https://github.com/portainer/portainer), checked 2026-12-15) | We did not find the supported platforms on the pages we read ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | — |
| Access model | Home page: "one privileged component in each cluster" ([source](https://www.portainer.io/), checked 2026-12-15); we did not find how Docker and Swarm hosts connect on the pages we read ([source](https://www.portainer.io/), checked 2026-12-15) | "No agent on the machines it watches. The binary is put there once with `homebutler deploy` and runs only when asked, over SSH — no daemon, no open port, nothing listening between runs." ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | Agent under 50 MB RAM; no open port on your servers ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on)) |
| Cost model | Portainer is licensed under the zlib license ([source](https://github.com/portainer/portainer), checked 2026-12-15); Business Edition is "Priced by the node, not the seat" with Starter at "$1,045/yr" and Scale at "$2,095/yr", Enterprise "Custom" ([source](https://www.portainer.io/pricing), checked 2026-12-15); "Business Edition is free for 3 nodes." ([source](https://www.portainer.io/features), checked 2026-12-15) | MIT license ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15); we did not find pricing on the pages we read ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | — |
| Changes | We did not find change reports on the pages we read ([source](https://www.portainer.io/features), checked 2026-12-15) | Reports "notable changes since the previous snapshot" ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | — |
| Scans | We did not find this on the pages we read ([source](https://www.portainer.io/features), checked 2026-12-15) | We did not find vulnerability scanning on the pages we read; its `doctor` check looks for "pending security updates or reboots" ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | A failed scan never reads as clean ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on)) |
| Alerts | We did not find this on the pages we read ([source](https://www.portainer.io/features), checked 2026-12-15) | `homebutler alerts --watch`, with default thresholds of CPU 90%, memory 85% and disk 90% ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | Alerts keep working when the AI is down ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on)) |
| AI | We did not find this on the pages we read ([source](https://www.portainer.io/features), checked 2026-12-15) | Built-in MCP server; we did not find an AI component on the pages we read ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15) | Secrets and personal data are removed on the host before anything leaves, and nothing is sent if that fails ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on)) |
<!-- compare:end -->

## Portainer

Portainer manages, Haetae watches and explains.

Portainer's README describes Portainer Community Edition as "a free, lightweight container management UI for Docker, Swarm, Podman, Kubernetes, and ACI environments" ([source](https://github.com/portainer/portainer), checked 2026-12-15). The README also says the Community Edition "is designed for homelabs, learning environments, personal projects, and other non-production deployments" and that it "is not intended for, or supported in, business, production, or any other environment where uptime, security posture, or data integrity matter" ([source](https://github.com/portainer/portainer), checked 2026-12-15).

Portainer lists "Deploy from a Git repository" and "GitOps automatic updates and webhooks" under Business Edition ([source](https://www.portainer.io/features), checked 2026-12-15). Its README says Business Edition adds "RBAC, GitOps, edge management, audit, SSO, and more" ([source](https://github.com/portainer/portainer), checked 2026-12-15), and its features page lists "RBAC" and "LDAP and OAuth authentication" under Business Edition ([source](https://www.portainer.io/features), checked 2026-12-15).

**Choose Portainer if**

- you run Kubernetes or Swarm, not only Compose ([source](https://github.com/portainer/portainer), checked 2026-12-15);
- a team needs RBAC, SSO or LDAP, which are Business Edition features ([source](https://github.com/portainer/portainer), checked 2026-12-15; [source](https://www.portainer.io/features), checked 2026-12-15);
- you want to click through container management, since Portainer is a "container management UI" ([source](https://github.com/portainer/portainer), checked 2026-12-15);
- you need fleet governance across many environments, which the features page lists under Business Edition ([source](https://www.portainer.io/features), checked 2026-12-15).

**Choose Haetae if**

- you run a handful of Compose servers and mainly want to know what changed and what needs you, with evidence ([promise](https://github.com/alexseymer/haetae#what-the-promise-rests-on));
- you do not want an inbound port on your servers ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on));
- you want a failed scan shown as failed, never as clean ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on)).

## homebutler

homebutler "tells you what changed on your server — only what's worth telling". It is a single Go binary with no database, and an MCP server is built in ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15). Its README says there is "No agent on the machines it watches" ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15). We did not find vulnerability scanning on the pages we read ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15).

**Choose it if**

- you run one homelab and want zero operating effort, since nothing runs between runs and there is no daemon ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15);
- you want change reports and threshold alerts, with a Telegram chat for `/report`, `/changes`, `/doctor` and `/status` ([source](https://github.com/Higangssh/homebutler), checked 2026-12-15).

**Choose Haetae if**

- you need a failed scan shown as failed, never as clean ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on));
- you want alerts that keep working when the AI is down ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on));
- you want the operator to act only at the Autonomy level you set ([claims table](https://github.com/alexseymer/haetae#what-the-promise-rests-on)).

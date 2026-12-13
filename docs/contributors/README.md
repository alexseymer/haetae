# Contributor documentation

This folder is for people who work on Haetae itself. It is not part of the published user site, but it stays readable here on GitHub. Users should start at the [user documentation](../README.md).

## Reading order

Start with [../../CONTRIBUTING.md](../../CONTRIBUTING.md) and the [core principle](principles.md), then the [spec](spec.md), the [architecture](architecture.md), the [stack decision](adr/0001-stack.md), the [roadmap](roadmap.md), and the [design notes](design/) for the area you touch. Check the [acceptance report](acceptance.md) for what is verified and how.

| Document | What is in it |
|---|---|
| [principles.md](principles.md) | The Linux principle: Unix design rules and the bazaar development model |
| [spec.md](spec.md) | One-page spec: scope, "Done correctly" criteria S1 to S11, out of scope |
| [roadmap.md](roadmap.md) | Steps M0 to M9 and their acceptance criteria |
| [architecture.md](architecture.md) | Components, packages, data flows, trust model |
| [adr/0001-stack.md](adr/0001-stack.md) | Technology stack decision |
| [design/m5-deploys.md](design/m5-deploys.md) | Deploy design |
| [design/m6-alerts-chat.md](design/m6-alerts-chat.md) | Alerts, incidents, chat, briefing design |
| [design/m7-security.md](design/m7-security.md) | Security scanning design |
| [design/m8-operator.md](design/m8-operator.md) | AI operator design |
| [acceptance.md](acceptance.md) | Acceptance report: each criterion, its test, measured value, caveats |
| [threat-model.md](threat-model.md) | Agent trust boundaries, Docker socket, AllowedCalls list (H5) |
| [benchmarks-m7.md](benchmarks-m7.md) | Scanner memory and Grype versus Trivy comparison |
| [release.md](release.md) | Building release artifacts and the server image |
| [security-ui.md](security-ui.md) | The Security tab and its API |

# Haetae

Haetae is an AI operator for Docker Compose servers. This glossary fixes the words used in the spec, the docs, the UI and the code, so that one word means one thing.

## Language

### Accounts and servers

**Organisation**:
The account that owns hosts, chat links, settings and data. Every row of customer data belongs to exactly one organisation.
_Avoid_: Tenant (except for the technical isolation of rows), account, workspace

**Stack**:
One Docker Compose project running on a host.
_Avoid_: Project (a legacy name in the schema and in agent commands), app

### Detecting problems

**Alert**:
One rule firing, for example a restart loop or a full disk. Alerts work without the AI.
_Avoid_: Notification, warning

**Incident**:
The set of related open **Alerts** on one host, handled and reported as one item.
_Avoid_: Issue, ticket

**Log-Event**:
A stored, filtered record of log lines with a count and an evidence excerpt. Never just "event".
_Avoid_: Event, log entry

**Finding**:
One result of a scan: a known vulnerability (CVE) in an image or a misconfiguration of a stack.
_Avoid_: Vulnerability (for the general case), issue

### Daily reports

**Briefing**:
The short daily message built from rules, at most three lines. It does not need the AI.
_Avoid_: Summary, report

**Digest**:
A daily summary written by the AI, either of logs or of **Findings**. It can be switched off.
_Avoid_: Briefing (that is the rule-based message), report

### Acting

**Autonomy level**:
How far the AI may act on its own: report only, suggest with approval, or act on safe actions. The default is report only.
_Avoid_: Mode, permission level

## Known debts

- "Tenant" and `org_id` coexist in the code; only the word "organisation" is used toward people.
- The schema and agent commands still say `project` where this glossary says **Stack**.
- "Finding" exists as four separate types in the code.

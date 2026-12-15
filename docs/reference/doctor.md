# Doctor

`haetae-agent doctor` checks one Docker host for the things that most often need attention: a full disk, low memory, containers that exited with an error or keep restarting, risky container settings, missing healthchecks and a pending reboot. It prints the result and sets an exit code that a script can act on.

## What it does

- **Read-only.** It changes nothing on the host and nothing in Docker. It does not start, stop or update a container.
- **No account and no network.** It does not contact the Haetae server or any other address, so it works on a host that is not enrolled.
- **Docker: GET calls only.** It lists the containers and inspects each one through the Docker Engine API socket.
- **Host: reads only.** It reads memory and disk usage from `/proc` and the filesystem, and checks whether a reboot marker file exists.

## Run it

Run the agent binary on the host as root, or as a user in the `docker` group:

```sh
haetae-agent doctor
haetae-agent doctor --json
```

| Flag | Default | What it sets |
|---|---|---|
| `--json` | off | print the report as JSON (see [JSON format](#json-format)) |
| `--docker-socket PATH` | `/var/run/docker.sock`, or `HAETAE_AGENT_DOCKER_SOCKET` | the Docker Engine API socket |
| `--proc-root PATH` | `/proc` | the proc filesystem to read memory from |
| `--disk-path PATH` | `/` | the filesystem whose usage is reported |

The text output has one line per check. The first two characters show the status: `ok`, `!!` a finding, `??` a check that could not run, `--` skipped. Items of a check follow, indented, as `container: detail`. This is the real output on a test host, with the host and container names replaced:

```text
!! disk: disk 81% used
ok memory: memory 59% available
ok containers_stopped: no container exited with an error
ok containers_restarting: no container is restarting
!! misconfig: 1 misconfiguration(s)
    db: root_user: user=root
!! healthcheck: 1 running container(s) without a healthcheck
    db: no healthcheck
ok reboot: no reboot required
-- findings: needs the Haetae server for details
```

The same run with `--json` prints (timestamp as recorded; the host and container names are replaced):

```json
{
  "version": 1,
  "hostname": "example-host",
  "checked_at": "2026-12-15T12:33:32.648955153Z",
  "checks": [
    {
      "id": "disk",
      "status": "finding",
      "severity": "medium",
      "summary": "disk 81% used"
    },
    {
      "id": "memory",
      "status": "ok",
      "summary": "memory 59% available"
    },
    {
      "id": "containers_stopped",
      "status": "ok",
      "summary": "no container exited with an error"
    },
    {
      "id": "containers_restarting",
      "status": "ok",
      "summary": "no container is restarting"
    },
    {
      "id": "misconfig",
      "status": "finding",
      "severity": "low",
      "summary": "1 misconfiguration(s)",
      "items": [
        {
          "container": "db",
          "detail": "root_user: user=root"
        }
      ]
    },
    {
      "id": "healthcheck",
      "status": "finding",
      "severity": "low",
      "summary": "1 running container(s) without a healthcheck",
      "items": [
        {
          "container": "db",
          "detail": "no healthcheck"
        }
      ]
    },
    {
      "id": "reboot",
      "status": "ok",
      "summary": "no reboot required"
    },
    {
      "id": "findings",
      "status": "skipped",
      "summary": "needs the Haetae server for details"
    }
  ]
}
```

## Checks

The checks come in a fixed order. "Could not check" means the check could not read what it needs; the Docker checks all report it when the Docker socket cannot be read.

| ID | What it looks at | Finding when | Severity |
|---|---|---|---|
| `disk` | used space of the filesystem at `--disk-path` | 80% or more used | `medium`; `high` at 90% or more |
| `memory` | available memory | less than 10% available | `medium` |
| `containers_stopped` | containers in state `exited` | exit code is not 0 | `medium` |
| `containers_restarting` | containers in state `restarting`, or with a restart count of 5 or more | any such container | `high` |
| `misconfig` | settings of each container: privileged mode, host network or host PID namespace, user `root`, dangerous added capabilities (`SYS_ADMIN`, `NET_ADMIN`, `ALL` high; `SYS_PTRACE` medium), the Docker socket mounted, ports published on all addresses | any setting found | the highest severity of the items: `critical` (Docker socket), `high`, `medium`, `low` (user `root`) |
| `healthcheck` | running containers | no healthcheck defined | `low` |
| `reboot` | the reboot marker file `/var/run/reboot-required` | the marker exists | `medium` |
| `findings` | not checked by the doctor | never; always `skipped` | none |

Notes:

- `misconfig` also lists ports published on all addresses. The doctor does not know the managed ingress, so its published ports can appear here too.
- `reboot` is `skipped` on distributions that have no such marker and no Debian version file, because the state is not known there.
- `findings` is `skipped` because the findings of containers are kept by the Haetae server; the doctor does not check them.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | every check is `ok`; `skipped` checks do not count |
| `1` | at least one check is a finding, and none could not run |
| `2` | at least one check could not run (this wins over `1`), or a flag is wrong |

## JSON format

`--json` prints one object:

- `version`: integer, always `1`. It changes only with a new major version of this format.
- `hostname`: the host name of the machine.
- `checked_at`: the time of the run, in UTC, RFC 3339 with nanoseconds.
- `checks`: the list of checks, in the order of the table above.

Each entry of `checks` has:

- `id`: the check ID from the table.
- `status`: `ok`, `finding`, `could_not_check` or `skipped`.
- `severity`: `low`, `medium`, `high` or `critical`; present only when `status` is `finding`.
- `summary`: one line for people.
- `items`: present only when there are items. Each item has `detail` and, for container checks, `container` (the container name without the leading `/`; omitted for host checks).

## What it never reads

- **Container environment values.** The Docker inspect result of a container includes its environment, but the doctor keeps none of it and prints none of it.
- **File contents.** The reboot marker is checked for existence only. The doctor does not open any file inside a container, and it does not read logs, images or volumes.

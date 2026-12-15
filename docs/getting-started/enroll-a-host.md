# Enroll a host

A host is a Linux server with Docker that you want Haetae to watch and deploy to. In our example it is hel1-prod, the server that runs the shop. Enrolling means installing a small program, the agent, on that server and telling it where your Haetae server is.

The agent connects outward to your Haetae server. It opens no port of its own, so you do not need to change the firewall of hel1-prod. The only exception is that your deployed apps need ports 80 and 443 if you want HTTPS for them.

## Enroll with one command

1. In the web interface open **Hosts** and press **Add host**.
2. Enter a **Host name**, for example `hel1-prod`, and a **Validity (hours)** for the token, between 1 and 168 (the default is 24). Press **Create token**.
3. Copy the command that appears and run it on hel1-prod as root. The token inside works only once.

The command downloads the installer from your own Haetae server, so hel1-prod does not need access to GitHub. Its shape is:

```sh
curl -fsS -k --pinnedpubkey '<web key pin>' 'https://haetae.example.com:8080/install.sh' | sh -s -- \
  --server 'https://haetae.example.com:8443' --token '<token>' --ca-pin 'sha256:<fingerprint>' \
  --web 'https://haetae.example.com:8080' --web-pin '<web key pin>'
```

The `-k` only skips the check against public certificate authorities. The `--pinnedpubkey` part is what makes sure you are talking to your own Haetae server and not somebody else.

After a few seconds hel1-prod shows as **Online** on the Hosts page. Charts for CPU, memory, disk and network fill in within minutes.

## What the installer does on the host

It checks that you are root and that `curl` and `sha256sum` exist, downloads the agent, a helper program used for scanning, and a small Docker socket proxy (`haetae-dockerproxy`), and verifies each against a checksum list before it installs anything. It puts them in `/usr/local/bin`, creates a folder `/var/lib/haetae-agent` for the agent's identity and state, enrolls with your token, creates the system users `haetae-agent` and `haetae-dockerproxy`, and starts both as systemd services that restart automatically.

The agent does **not** join the `docker` group. Only the proxy process has `docker` as a supplementary group and talks to `/var/run/docker.sock`; its primary group is `haetae-agent` so `/run/haetae/` is group-readable by the agent. The agent uses allowlisted sockets under that directory. That keeps a compromised agent from making arbitrary Docker calls. On an upgrade from an older install, the installer starts the proxy, checks the sockets as the `haetae-agent` user (not only as root), switches the agent to those sockets, watches it for half a minute (the agent must stay active without restarting and pass the check as `haetae-agent` every few seconds), and only then removes `haetae-agent` from the `docker` group and restarts the agent, so that the running process loses its Docker group too. If any step fails on an upgrade, the installer puts the previous agent unit back, restarts the agent with it, keeps (or restores) the `docker` group membership and exits with an error that says what it did. On a fresh install there is no previous unit: a failure disables the agent and removes its unit, so nothing keeps running without Docker access. A re-run over a working proxy install never removes its unit: if the re-run fails, the installer puts that working unit back. If restarting the agent fails even after the restore, the installer says `haetae-agent is NOT running`.

If the host cannot run the proxy (no systemd, rootless Docker, or similar), append `--legacy-docker-group` to the install command. That keeps the old behaviour: the agent is added to the `docker` group (with a warning — Docker access is practically root on that machine) and no proxy unit is installed.

The host mode decides what the agent may do at the socket. A new install uses `--mode observe`: the agent reads Docker through a read-only socket (GET and HEAD calls only), so it cannot change containers, images or networks through Docker. Upgrades keep the mode of the existing agent unit (a unit without a mode is `deploy`, as before). Pass `--mode restart` or `--mode deploy` to choose another mode; any other value is refused before anything is changed.

If you re-run the command later, an already enrolled host is not enrolled again; only the programs and units are updated.

The proxy and the agent are tied together by design: restarting `haetae-dockerproxy` (for example when you re-run the installer) restarts the agent, which reconnects on its own. The host needs a `docker` group (the installer checks this before it changes anything). SELinux and AppArmor profiles were not tested with the proxy; if your host enforces one and the check below fails, use `--legacy-docker-group` and report it.

To check the proxy: `systemctl status haetae-dockerproxy`, then `haetae-dockerproxy --check` as root and again as the agent user (`runuser -u haetae-agent -- haetae-dockerproxy --check`). A root-only check can succeed while the agent still cannot reach `/run/haetae/`. To read the agent's log: `journalctl -u haetae-agent`.

### Going back to the old setup

If the proxy does not work on a host, run the installer command again with `--legacy-docker-group`. It writes the agent unit without the proxy settings, adds `haetae-agent` to the `docker` group again and restarts the agent, then watches it for half a minute. If it does not stay up, the installer puts the previous proxy unit back and removes `haetae-agent` from the `docker` group again if this run added it. It does not download or install the proxy, and an already installed proxy is left running but unused. To remove the proxy completely afterwards: `sudo systemctl disable --now haetae-dockerproxy`, delete `/etc/systemd/system/haetae-dockerproxy.service` and `/usr/local/bin/haetae-dockerproxy`, run `sudo systemctl daemon-reload`, and optionally `sudo userdel haetae-dockerproxy`.

## Limiting what the operator may do on one host

The AI operator's autonomy level (see [Concepts](../concepts/#autonomy-levels-report-suggest-act)) is set for the whole organisation, but each host can lower it. The agent takes a setting `--max-autonomy` with the values `report`, `suggest` or `act`, and the lower of the two settings wins. For example, to make sure the operator can never restart anything on hel1-prod, create a systemd override:

```sh
sudo systemctl edit haetae-agent
# in the editor:
# [Service]
# ExecStart=
# ExecStart=/usr/local/bin/haetae-agent run --state-dir /var/lib/haetae-agent --max-autonomy report
sudo systemctl restart haetae-agent
```

## Removing a host

As an administrator, open the host and press **Remove host**. The agent is disconnected at once and cannot come back with its old certificate. The host disappears from lists, alerts and briefings. Nothing is deleted from the database and the containers on the server keep running. The agent software stays installed until you remove it from the server yourself: stop and disable the services (`haetae-agent` and, if present, `haetae-dockerproxy`), delete `/etc/systemd/system/haetae-agent.service`, `/etc/systemd/system/haetae-dockerproxy.service`, `/usr/local/bin/haetae-agent`, `/usr/local/bin/haetae-inventory`, `/usr/local/bin/haetae-dockerproxy` and `/var/lib/haetae-agent`, and remove the `haetae-agent` and `haetae-dockerproxy` users. The `haetae-caddy` container and the containers of deployed projects are left alone. You can enroll the same host name again later with a new token.

To only pause a host without removing it, run `sudo systemctl disable --now haetae-agent haetae-dockerproxy` on it. It then shows as offline and keeps its history.

An agent's certificate is valid for one year. The agent renews it by itself over its open connection when fewer than 30 days remain, so you do nothing. If a host stays offline so long that renewal cannot happen, Haetae raises a "client certificate expires" alert; bring the host back online or, if the certificate has already expired, remove it and enroll it again.

If the host does not come online, see [A host shows offline](../problems/#a-host-shows-offline).

Next: [Deploy an app](./deploy-an-app).

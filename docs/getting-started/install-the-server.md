# Install the server

The Haetae server is the part you open in your browser. It is two containers by default, the Haetae server and its PostgreSQL database, started with Docker Compose. An optional third container for Signal (`signal-cli`) is available behind the Compose profile `signal`; see [Signal](../guides/signal). In our example you would put it on a small machine of its own, or on hel1-prod itself for a first trial. One machine can be both the server and a managed host.

The self-hosted version has every feature. It does not send data to the Haetae authors. The server only reaches out to three things: the public vulnerability database list (so it can tell you about known security problems), and the chat services and AI provider that you choose to configure.

## What you need

You need a Linux machine with Docker and Compose version 2 (check with `docker compose version`), plus `git` and `curl`. Two TCP ports must be free: 8080 for the web interface and 8443 for the connection that your servers use to reach Haetae. Any server you later want to manage must be able to reach both ports. Haetae never connects to your servers by itself; they connect to it. You also need root access or `sudo`, because the installer writes its files to `/opt/haetae`.

## Build the image and run the installer

Once a release exists, the installer pulls the signed image `ghcr.io/alexseymer/haetae-server` by default, so a plain `sudo sh deploy/install-server.sh` is enough and you can skip this build. Until then (or to run your own changes) build the image from the repository. Clone it anywhere except `/opt/haetae`:

```sh
git clone https://github.com/alexseymer/haetae.git haetae-src
cd haetae-src
docker build -t haetae-server:local .
sudo HAETAE_IMAGE=haetae-server:local HAETAE_NO_PULL=1 sh deploy/install-server.sh
```

The first build includes the web interface and takes several minutes. The two settings in front of the installer tell it to use the image you just built and not to try to download one.

When it finishes, the installer prints a web address such as `https://203.0.113.10:8080` and a one-time setup code. Keep both for the next step.

If the servers you want to manage cannot reach that address (for example because the installer picked a private address), set `HAETAE_HOST` to a name or address they can reach, such as `HAETAE_HOST=haetae.example.com`. This name goes into the server's certificate and into the commands that enroll hosts, so decide it before you enroll anything.

If a port is already in use, the installer stops with a message saying so. You can pick other ports with `HAETAE_WEB_PORT` and `HAETAE_GATEWAY_PORT`.

## Try it on this machine

To see results without opening a browser, run the installer with `--enroll-this-host`. It creates the first administrator, enrols the machine it runs on as a Host in mode `observe` (it reads and reports, and never changes anything), and prints the sign-in address and the password:

```sh
sudo HAETAE_ADMIN_EMAIL=you@example.com HAETAE_ORG_NAME="My servers" sh deploy/install-server.sh --enroll-this-host
```

`HAETAE_ADMIN_EMAIL` is required; `HAETAE_ORG_NAME` defaults to `My servers`. The password is shown once: keep it. Running the command again changes nothing. If setup was already done, the password is not shown again and the host is enrolled from the web interface with **Add host**. Without the option the installer behaves as described above and you enter the setup code in the browser.

## Where things live

Everything is under `/opt/haetae`. Your own settings go in `/opt/haetae/haetae.env`, a commented template that the installer creates once and never overwrites. Settings for chat and the AI operator go there, one `KEY=value` per line. After editing it, apply the change by running the installer again, or with `cd /opt/haetae && docker compose up -d`. The other files in the folder are rewritten on every installer run, so do not edit them. The full list of settings is on the [environment variables](../reference/environment-variables) page.

## Your own certificate and a reverse proxy

The first time you open the web address, your browser will warn about the certificate. That is expected: the server issues its own certificate from its own certificate authority. If you have a real certificate, put the files into the server container and set `HAETAE_WEB_TLS_CERT` and `HAETAE_WEB_TLS_KEY` in `haetae.env`. Only the path to a supplied certificate file was tested, not automatic public certificates for the Haetae web address itself.

If you put a reverse proxy in front, it must talk to `https://<server>:8080` (the web port always speaks TLS). Set `HAETAE_WEB_URL` to the address people type and `HAETAE_TRUSTED_PROXIES` to the proxy's address, so that login limits see the real visitor. Pass port 8443 through as plain TCP, not through a proxy that ends TLS, because your servers authenticate with client certificates.

## Backups, upgrades and removal

Two things need a backup: the database and the data volume. The data volume holds the server's own certificate authority and the key that protects stored Git tokens. If you lose them, every host has to be enrolled again and Git tokens must be re-entered. A database dump looks like this:

```sh
docker compose --project-directory /opt/haetae exec -T db pg_dump -U haetae haetae > haetae.sql
```

### Restore

Use this to move the server to a new machine, or to bring it back after its data is lost. These are the steps that the automated test `TestBackupAndRestore` (`test/selfhost`) runs: it backs up a server with data, installs a second server from scratch, restores the backup into it and checks that it has the same users and the same certificate authority (CA). The database is dropped and created again before the restore: `pg_restore --clean` fails on the partitioned metrics tables. Use the backup commands below, not the `haetae.sql` example above: `pg_restore` needs the custom format (`-Fc`). The data volume of the default project `haetae` is named `haetae_data`.

On the old server, from `/opt/haetae`:

```sh
cd /opt/haetae
docker compose exec -T db pg_dump -U haetae -Fc haetae > haetae.dump
docker run --rm -v haetae_data:/data -v "$PWD":/backup busybox:1.37 tar -C /data -cf /backup/data.tar .
```

On the new server, run the installer with the same `HAETAE_HOST` and ports, so the addresses in the certificates do not change. Copy `haetae.dump` and `data.tar` into `/opt/haetae`. Then stop the server, replace its data volume with the backup, restore the database and start the server again. The data volume must be restored before the database, because it holds the CA.

```sh
cd /opt/haetae
docker compose stop server
docker run --rm -v haetae_data:/data -v "$PWD":/backup busybox:1.37 sh -c 'cd /data && rm -rf ./* ./.[!.]* ./..?* 2>/dev/null; tar -C /data -xf /backup/data.tar'
docker compose exec -T db psql -U haetae -d postgres -c 'DROP DATABASE haetae WITH (FORCE)'
docker compose exec -T db psql -U haetae -d postgres -c 'CREATE DATABASE haetae'
docker compose exec -T db pg_restore -U haetae -d haetae --no-owner < haetae.dump
docker compose up -d server
```

Then sign in with an administrator of the old server and check that the users are there. Create an enrolment token on the new server and compare the `--ca-pin` in its command with the one on the old server: they must be equal. The data volume holds the CA, and agents fail to connect without it. If the pins differ, the data volume was not restored correctly; do not change the pin by hand.

To upgrade, build or pull the newer image and run the installer again with the same settings. It keeps your database password and data and recreates the containers. To upgrade the small program on a host, run the host's install command again; see [Enroll a host](./enroll-a-host).

To remove Haetae, run `docker compose --project-directory /opt/haetae down -v` and delete `/opt/haetae`. The `-v` deletes the database and data. Leave it out to keep them.

Continue with [First login](./first-login).

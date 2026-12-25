# Watching vulnerabilities

Haetae looks inside every running container and tells you which known security problems (CVEs) affect the software in it. You find the results on the host page under the **Security** tab. On the Hosts list a badge shows the number of critical plus high findings. Members can read the results; administrators can force a scan and change the update setting.

## How a scan works

For each running image, the agent lists the installed packages with their versions. It does this when a container starts, after a deploy turns healthy, once a day, and whenever an administrator presses **Scan now**. Only the list of packages leaves the host, never the contents of the image. The server compares that list with a public vulnerability database. For each finding you see the CVE, its severity, the package, the version you have and the version that fixes it.

The server checks for a new database every ten minutes and matches everything again when there is one. When a new problem affecting a running container appears, you are alerted within about 15 minutes. Alerts are raised for high and critical findings that are new since the container started; the problems already present at first evaluation are shown but not alerted.

To keep the database from downloading, set `HAETAE_VULN_DB_URL=off` in `haetae.env`. The Security tab then says the vulnerability database is not configured.

## Reading the results

The most important rule: Haetae never turns a failure into "no vulnerabilities". You will see one of these states:

**Scan failed** with a reason means the inventory failed, timed out or ran out of memory. It is not clean, and the Hosts list shows `scan failed`. **Not scanned yet** and **Scan pending** are what they say. **Matching pending** means the package list is stored but not yet compared, perhaps because the database is not ready; this is not clean either, and it is retried. Only a line such as "Scanned ... (database ...)" with counts is a real result.

Large images are the usual reason for a failed scan. The helper that lists packages may use 256 MiB; an image such as `node:22-bookworm` needs more, and `alpine` needs much less. On a small server expect big images to end as scan failed. The fix is in [A scan fails](../problems/#a-scan-fails).

A scan can be valid and still incomplete. Some files in the image could not be read fully, so packages can be missing. The tab then says how many files could not be read. A damaged package database of the operating system makes the scan fail instead. Some lockfiles have no end marker (`yarn.lock` version 1, `Gemfile.lock`, `requirements.txt`): if such a file is cut off after its first packages, the scan cannot notice it.

## More on the tab

Besides vulnerabilities, the tab reports risky settings of your containers: published ports (database ports rank higher), the Docker socket mounted into a container (critical), running as root, privileged mode, host network, host process view, dangerous capabilities, and certificates that are about to expire. It also lists outbound connections per container, grouped by destination, so you can notice that `shop-web` suddenly talks to an address it never used. That needs the `nf_conntrack` module on the host. If it is missing, the tab says so; containers on the host network cannot be attributed and are listed as not monitored.

## Image updates

For each container Haetae decides whether a newer image is available and whether it is old enough to trust. A new image waits 48 hours before it counts as eligible, unless it fixes a critical vulnerability of the running image. An administrator can tick **Automatically pull eligible image updates** on the tab. This is off by default. Even when on, this setting only pulls the image; it restarts nothing. You apply the image with **Update now**, or let a Stack update itself. A project whose Compose file loads a file from the network (`include` or `extends` with a Git or `oci://` address) is not updated by Haetae.

### Automatic updates

On the **Containers** tab each Stack shows `Updates: manual`. For a host in deploy mode an administrator can set a Stack to automatic with **Change**. Haetae then applies an eligible image by itself, waits until the service is healthy, and puts the previous image back if it does not.

- **Patch versions only** is on by default: 1.2.3 to 1.2.4, not to 1.3.0. It compares the version labels of the images; an image without one is not updated automatically.
- A daily time window limits when an update may start. The times are UTC.
- Only containers that report `healthy` are updated. A service without a health check is not updated automatically.
- If the service's Compose configuration changed since the container was started (environment, an `env_file`, command, labels and so on), or Haetae cannot check this, it is not updated automatically. Apply the change yourself with `docker compose up -d`, or use **Update now**, which applies the change together with the image and says so in the result. An upgrade of Docker Compose can look like such a change. Haetae does not try the refused image again by itself; it continues with the next one.
- After a failed update the Stack pauses and you get an alert. **Resume** continues with the next image; the failed one is not tried again automatically.
- Volumes are never touched, so Haetae cannot undo what a new version changed in its data. Keep databases on manual, and keep backups.

The daily Briefing says how many automatic updates succeeded.

## Asking about security

In chat, `/security` gives a short security digest for all hosts, and `/security hel1-prod` for one host. It lists open critical and high findings, what is new, risky settings, available image fixes and the health of the scans, and it states failed or pending scans as unknown. See [Chat commands](./chat-commands).

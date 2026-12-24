# Approved security derivatives

This optional server-local policy tracks official Dokploy `latest`, PostgreSQL
major 16, and Traefik 3.7 security patches. It never restarts the Docker daemon
or reboots the host. Application restarts must be explicitly approved.

Current operator policy (2026-10-02, superseding earlier supervision rules): all
application/service restarts, Docker daemon restarts and host reboots may be
automatic. The operator explicitly approved disabling Swarm autolock for
unattended recovery. Enable that tradeoff only through the protected policy:

```bash
bash /root/overlays/dokploy/maintenance/enable-unattended-recovery.sh --approved-disable-autolock
```

The enablement requires a successful encrypted recovery backup, retains
rollback copies of the old update configuration, and enables required-reboot
maintenance at 04:45 server time. A two-minute watchdog requires three failed
checks, a 30-minute cooldown and at most three recovery attempts per day per
target. It avoids updater/backup/package-maintenance conflicts and does not
delete data or reboot on arbitrary health failures. Swarm itself reconciles unhealthy service tasks. This
does not authorize automatic database major migrations, destructive restores,
bypassing acceptance tests, or restarting unrelated deployments without cause.

After base hardening and Dokploy admin/2FA enrollment, create a dedicated,
expiring API key with a bounded rate limit of at least 240 requests/hour.
Store it in a root-owned mode-0600 JSON file:

```json
{"url":"http://127.0.0.1:3000","token":"<dedicated key>"}
```

No deployment identifier or user credential is embedded in these scripts.

Following approval, install the policy from the synced companion tree:

```bash
bash /root/overlays/dokploy/maintenance/install.sh --approved-api-config /root/paas-api.json
systemctl start dokploy-auto-update.service
```

The installer does not itself deploy an image or restart Docker. The updater
builds immutable, root-provenanced images and tests a RAM-only cloned database
and isolated panel with no production mounts, published ports, or Docker
socket. It requires authenticated API acceptance and refuses unauthenticated
access. Only after paired acceptance and encrypted recovery snapshots does it
update production services. It verifies exact live image IDs and health, and
rolls failed image changes back without automatically overwriting user data.

Dokploy is the published stable image with security patches on top; it is not
recompiled, so a change to its own build cannot stop the updates. The patch
layer adds current Debian updates, the newest runtime of the same Node major,
the newest npm of the same major and rebuilt esbuild binaries. The `pack` and
`railpack` builders are removed: apps must build with Nixpacks, a Dockerfile or
Compose. PostgreSQL remains major 16; gosu is rebuilt from the corresponding
upstream release with the current stable Go compiler. No prerelease fixes are
installed automatically. Vulnerable modules inside Dokploy's own bundle can
only be fixed by a Dokploy release and stay visible in the scan.

Checks run every six hours through the existing timer. The patch layer refreshes
daily. Unchanged software
fingerprints preserve production tags and avoid application restarts. Root-owned
receipts live under `/var/lib/server-hardening/paas-images`; the validator requires
actual base-label/image-ID provenance, not merely a local image name.

Recovery archives include database, service definitions, configuration, registry
credentials and mounted Swarm secrets. Unchanged source files of an application
checkout are left out when its Git remote holds that commit; `manifest.json`
lists each checkout and commit, so clone those again after a restore. Local
changes and untracked files such as `.env` are always kept. Plaintext is confined to RAM/pipes; only
`age` ciphertext is written. The operator's off-server SSH private key decrypts
the archives: without it no copy can be opened, so keep that key in a second safe
place. Restore drills and secret presence checks must be performed.

`controlplane-offsite.timer` copies every archive off the server each morning and
then deletes local archives older than 30 days. An archive is deleted only when the
store has just confirmed its size and SHA-256, and the newest one always stays.
Without a configured store nothing is copied or deleted. The installer enables the
timer only when `/etc/dokploy/paas-hardening/offsite.json` (root-owned, mode 0600)
names the destination:

```json
{"url":"https://<your store>/<path>"}
```

The store answers `GET <url>/<archive name>` with `{"size", "sha256"}` of the copy
it holds or 404, and stores the body of `PUT <url>/<archive name>` if it matches the
`X-Content-SHA256` header, with the same answer. Give the server an address that can
add archives but not read, replace or delete them, so that someone who takes over
the server cannot destroy the copies. A small Worker in front of a private object
storage bucket is enough.

The updater cannot promise zero downtime on one VPS. Docker runtime maintenance
and required host reboot automation use the explicitly approved policy above.
Database major migrations and data restores remain explicit decisions. Archive
size/headroom guards fail closed rather than fill the disk.
Unfixed and major/prerelease-only vulnerability findings remain reportable.

The builder supports `--candidate-source <protected staging directory>` for
isolated preparation. Candidate sources must be root-owned/private under
`/var/lib/server-hardening/paas-images/candidate-sources`. Receipts stay
separate from production update state; candidate builds do not edit production
service definitions or prune production recovery pins.

Native esbuild binaries are discovered from the installed application modules,
rebuilt from their exact stable upstream tags with the current stable Go
compiler, and replaced without changing the JavaScript/API version. Upstream
logger/helper unit tests and byte-for-byte JS/TS/JSX transform comparisons must
pass. Symbolic links are not followed during discovery. Compiler version, source
commits and replacement hashes are recorded in the immutable candidate image
and included in its software fingerprint.

`security-floors.json` lists the lowest accepted version of reviewed packages.
A candidate whose application or npm modules contain an older stable version is
refused, and the running version stays. npm refreshes only within its approved
major.

With a checksum-verified `trivy` binary installed, the installer also enables a
daily read-only CVE scan using the current advisory database. It scans the host
and exact running PaaS images, not secrets or unrelated workloads, and
stores root-only reports in `/var/lib/server-hardening/vulnerability-scans`.
This detects newly published advisories; it does **not** automatically change
the fixed-version application dependency floors. Review findings and advance
those floors through tests. The timer has bounded CPU/memory and does not
restart services.

`maintenance-alert.timer` looks every hour at the last success of the updater,
the control-plane backup and its off-server copy, the vulnerability scan and the
server check. When one
has not succeeded for 30 hours it posts `{"subject", "text"}` as JSON to an
HTTPS webhook, repeats that weekly, and says when everything works again. The
installer enables it only when `/etc/dokploy/paas-hardening/alert.json`
(root-owned, mode 0600) names the destination:

```json
{"webhook":"https://<your alert endpoint>"}
```

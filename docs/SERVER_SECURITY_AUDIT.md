# Auditing a hardened server

Use this after a rebuild and every few months. `base/validate.sh` proves the
settings this project manages. The rest of this page covers what it cannot
judge, because the answer depends on who still needs an access path. Every
command is read-only. Keep addresses, names and results out of this public
repository.

## 1. Settings: run the validator

```bash
bash /root/base/validate.sh --json
```

Expect no `FAIL`. Then compare the installed scripts with this repository, since
a hand edit on the server is lost at the next refresh:

```bash
ssh root@SERVER 'cd /root && find base lib overlays -type f ! -name "*.pyc" -exec sha256sum {} +' | sort -k2 > server.txt
git ls-files base lib overlays | xargs shasum -a 256 | sort -k2 > repo.txt
diff server.txt repo.txt
```

## 2. Access that outlives its purpose

| Look at | How | Remove when |
| --- | --- | --- |
| Root SSH keys | `ssh-keygen -lf /root/.ssh/authorized_keys`, then search `journalctl -u ssh` for each fingerprint | The key belonged to a temporary agent, operator or laptop |
| SSH drop-ins | `sshd -T` and `ls /etc/ssh/sshd_config.d` | Any file sorts before `00-base-hardening.conf` |
| PaaS API keys | The panel's API key list: last use, expiry, rate limit | It has no expiry, or was not used for a month |
| Repository deploy keys | The Git host's deploy key page: last use, write access | It can write, or nothing uses it |
| Tailnet members | The Tailscale admin console: users, devices, access rules | A user or device should not reach ports 22 and 3000 |
| Public hostnames | Request each one without credentials, including its API paths | It answers with data instead of 401, 403 or a login |

## 3. What is reachable

Test from outside as well as reading the rules; the two can disagree.

- On Dokploy hosts the `SECURE-TAILSCALE-INPUT-A`/`-B` chain runs before UFW and
  drops every tailnet port it does not list. A UFW `allow` on `tailscale0`
  therefore opens nothing on its own.
- Do not insert rules into that chain from a separate unit. The refresh timer
  builds the other chain and swaps them, so the extra rule disappears and the
  unit then fails at every start. Bind the service to loopback and use
  `ssh -L` with `SSH_TCP_FORWARDING=local`, or publish it through the proxy with
  its own login.

## 4. Application containers

The Docker daemon settings leave privilege controls to each application, because
some service templates need them. Give every container you write yourself:

```yaml
    user: "10000:10000"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 512
    read_only: true
    tmpfs: [/tmp]
```

Publish ports on `127.0.0.1` only, and avoid `network_mode: host`, `privileged`
and the Docker socket. Drop `read_only` only when the image cannot run with it.

A container that runs once as root to prepare a volume needs far less than the
default. Give it only what that step uses:

```yaml
    cap_drop: [ALL]
    cap_add: [CHOWN]
    network_mode: none
    security_opt: ["no-new-privileges:true"]
```

Measure before setting `pids_limit`: read `pids.peak` in the container's cgroup
after a full run of its heaviest work, not at idle, and allow several times that.
Threads count, so a limit set from an idle reading fails only under load.

## 5. Leftovers

- `systemctl --failed` and `systemctl list-timers --all`: a unit that has failed
  for weeks without anyone noticing usually belongs to something unused.
- `docker image ls`: the updater keeps the live build, the rollback build and the
  three newest pins of each component. Anything else named
  `local/paas-*-hardened` should not exist.
- `/var/lib/server-hardening/controlplane-backups`: archives should stay about
  the size of the configuration. Sudden growth means that source code or data is
  being kept under `/etc/dokploy`; the snapshot stops at 128 MB, and updates stop
  with it. Old archives are not deleted automatically. They are also stored only
  on this server, so losing the server loses them: copy the encrypted archives
  elsewhere, keep the decryption key off the server, and test one restore.
- `dpkg -l 'linux-image-*'`: keep the running kernel, the newest one and one
  fallback. Each older kernel adds thousands of findings to the vulnerability
  scan although it never runs.

## 6. Vulnerability scan findings

The scan lists what is installed, not what an attacker can reach. For each
serious finding with a fix, answer three questions before planning work:

1. Does a running container or service load that copy? Old images, unused
   kernels and build tools account for most findings; remove those instead.
2. Is the flawed feature in use? A token forgery flaw that needs a shared-secret
   algorithm does not apply to a service that accepts only public-key signatures.
3. Who can send it input: the internet, the tailnet or only this server?

Update at once when all three answers are bad. Otherwise take the fix with the
next normal update of that component, and write down why it could wait.

## 7. Before the next restart

Automatic updates restart the server at night, so check while someone is awake
that it will come back:

- The newest kernel is complete: `/boot/vmlinuz-*`, `/boot/initrd.img-*` and
  `/lib/modules/*` all exist for it, and it is the first entry in
  `/boot/grub/grub.cfg`. Check this again after removing old kernels.
- An older kernel is still installed as a fallback.
- `systemctl is-enabled docker tailscaled ssh.socket ufw fail2ban auditd` all
  answer `enabled`. Without `tailscaled` there is no way in except the
  provider's console.
- Every extra IP address in `ip -br addr` comes from `/etc/netplan` or from an
  enabled unit. One added by hand with `ip addr add` disappears.
- After the restart, run the validator and compare `docker ps` with the list from
  before.

## 8. Findings of the 2026-12-24 audit

| Finding | Permanent fix |
| --- | --- |
| The WAN interface accepted IPv6 redirects although `all` and `default` refused them: the kernel does not copy either value to an existing interface | A sysctl pattern for boot, a loop for the running system, and a validator check of every interface |
| A hand-made drop-in sorted before the managed one and allowed all SSH forwarding; nothing reported it | `SSH_TCP_FORWARDING`, plus validator checks of every forwarding setting and of the drop-in order |
| Unix-socket forwarding was never restricted | `AllowStreamLocalForwarding no` |
| Superseded PaaS images lost their pin but stayed on disk, about 2.5 GB each | The updater removes the image with the pin |
| Each recovery archive repeated the source code of every application, a third of the way to the size limit | Files that the Git remote already holds are left out |
| Root keys of temporary agents were still valid | The validator reports the number of root keys; section 2 covers the review |

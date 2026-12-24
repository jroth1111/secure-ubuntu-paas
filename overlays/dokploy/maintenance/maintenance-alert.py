#!/usr/bin/env python3
"""Send one message when scheduled maintenance has not succeeded for over a day."""
import datetime, json, os, pathlib, re, stat, subprocess, tempfile, time, urllib.request

STATE = pathlib.Path('/var/lib/server-hardening')
CONFIG = pathlib.Path('/etc/dokploy/paas-hardening/alert.json')
OFFSITE = pathlib.Path('/etc/dokploy/paas-hardening/offsite.json')
MEMORY = STATE / 'maintenance-alert/state.json'
LIMIT = 30 * 3600  # the daily jobs start up to 30 minutes late, so one missed day is reported the same morning
REPEAT = 7 * 86400
JOBS = {
    'update': ('Dokploy and database update', 'dokploy-auto-update'),
    'backup': ('Dokploy configuration backup', 'controlplane-backup'),
    'offsite': ('off-server copy of the Dokploy configuration backups', 'controlplane-offsite'),
    'scan': ('vulnerability scan', 'vulnerability-scan'),
    'validate': ('server security check', 'hardening-validate'),
}


def webhook():
    metadata = CONFIG.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise SystemExit('Unsafe alert config')
    url = json.loads(CONFIG.read_text()).get('webhook')
    # The address can carry a key: never print it.
    if not isinstance(url, str) or not re.fullmatch(r'https://[^\s"]+', url):
        raise SystemExit('Invalid alert webhook')
    return url


def last_update():
    for line in (STATE / 'dokploy-update-state').read_text().splitlines():
        if line.startswith('last_check_epoch='):
            return int(line.partition('=')[2])


def last_backup():
    return max((path.stat().st_mtime for path in (STATE / 'controlplane-backups').glob('*.age')), default=None)


def last_offsite():
    if not OFFSITE.exists():
        return float('inf')  # no store is configured, so there is nothing to miss
    return json.loads((STATE / 'controlplane-backups/offsite.json').read_text())['checkedAt']


def last_scan():
    summary = json.loads((STATE / 'vulnerability-scans/summary.json').read_text())
    return datetime.datetime.fromisoformat(summary['checkedAt']).timestamp()


def last_validate():
    shown = subprocess.check_output(['systemctl', 'show', 'hardening-validate.service', '--timestamp=unix',
        '-p', 'Result', '-p', 'ExecMainExitTimestamp'], text=True, timeout=20)
    values = dict(line.split('=', 1) for line in shown.splitlines() if '=' in line)
    ended = values.get('ExecMainExitTimestamp', '').removeprefix('@')
    # After a reboot the unit has not run yet: that is neither a success nor a failure.
    return int(ended) if values.get('Result') == 'success' and ended.isdigit() else None


def successes(memory, now):
    """The newest known success of each job; a job never seen to succeed counts from the first look."""
    found = {}
    for job, read in (('update', last_update), ('backup', last_backup), ('offsite', last_offsite),
                      ('scan', last_scan), ('validate', last_validate)):
        try:
            seen = read()
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            seen = None
        found[job] = max(memory.get('success', {}).get(job, 0), min(seen or 0, now)) or now
    return found


def message(failing, success):
    lines = [f'- {JOBS[job][0]}: last succeeded {time.strftime("%d %b %Y %H:%M %Z", time.localtime(success[job]))}. '
             f'Details: journalctl -u {JOBS[job][1]}' for job in failing]
    return {'subject': 'Server maintenance is failing: ' + ', '.join(JOBS[job][0] for job in failing),
            'text': 'These jobs have not succeeded for more than a day:\n' + '\n'.join(lines)}


def send(url, body):
    request = urllib.request.Request(url, json.dumps(body).encode(),
        {'Content-Type': 'application/json', 'User-Agent': 'server-maintenance'})
    urllib.request.urlopen(request, timeout=20).close()


def save(memory):
    MEMORY.parent.mkdir(mode=0o700, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.state-', dir=MEMORY.parent)
    with os.fdopen(fd, 'w') as handle:
        json.dump(memory, handle)
    os.replace(name, MEMORY)


def main(now=None):
    now = int(now or time.time())
    url = webhook()
    try:
        memory = json.loads(MEMORY.read_text())
    except (FileNotFoundError, ValueError):
        memory = {}
    success = successes(memory, now)
    failing = [job for job in JOBS if now - success[job] > LIMIT]
    reported = memory.get('reported', [])
    memory = {'success': success, 'reported': reported, 'sentAt': memory.get('sentAt', 0)}
    save(memory)
    if set(failing) - set(reported) or failing and now - memory['sentAt'] > REPEAT:
        send(url, message(failing, success))
        memory['sentAt'] = now
    elif reported and not failing:
        send(url, {'subject': 'Server maintenance is working again', 'text': 'Every scheduled maintenance job has succeeded.'})
    # Saved only after the send: a message that did not go out is tried again at the next run.
    save({**memory, 'reported': failing})


if __name__ == '__main__':
    os.umask(0o077)
    main()

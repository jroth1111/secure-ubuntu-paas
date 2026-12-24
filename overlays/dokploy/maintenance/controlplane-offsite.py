#!/usr/bin/env python3
"""Copy every encrypted control-plane archive off this server, then drop local ones older than 30 days.

The store is any HTTPS address that answers, for <address>/<archive name>:
  GET  {"size", "sha256"} of the copy it holds, or 404
  PUT  the archive, its digest in X-Content-SHA256: stores it, answers as GET does and never replaces a copy
"""
import hashlib, json, os, pathlib, re, stat, sys, tempfile, time, urllib.error, urllib.request

BACKUPS = pathlib.Path('/var/lib/server-hardening/controlplane-backups')
CONFIG = pathlib.Path('/etc/dokploy/paas-hardening/offsite.json')
NAME = re.compile(r'controlplane-\d{8}T\d{6}Z-[0-9a-f]{6}\.tar\.gz\.age')
KEEP = 30 * 86400
ATTEMPTS = 5


def address():
    metadata = CONFIG.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600:
        raise SystemExit('Unsafe off-server backup config')
    url = json.loads(CONFIG.read_text()).get('url')
    # The address can carry a key: never print it.
    if not isinstance(url, str) or not re.fullmatch(r'https://[^\s"?#]+[^\s"?#/]', url):
        raise SystemExit('Invalid off-server backup address')
    return url


def identity(path):
    with path.open('rb') as archive:
        return {'size': os.fstat(archive.fileno()).st_size, 'sha256': hashlib.file_digest(archive, 'sha256').hexdigest()}


def ask(url, path, mine=None):
    """What the store holds under this archive's name, or None; with `mine`, store the archive first."""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with path.open('rb') as archive:
                headers = {'User-Agent': 'server-maintenance'}
                if mine:
                    headers |= {'Content-Length': str(mine['size']), 'Content-Type': 'application/octet-stream',
                                'X-Content-SHA256': mine['sha256']}
                request = urllib.request.Request(f'{url}/{path.name}', data=archive if mine else None,
                                                 method='PUT' if mine else 'GET', headers=headers)
                with urllib.request.urlopen(request, timeout=300) as response:
                    held = json.loads(response.read())
            return {'size': held['size'], 'sha256': held['sha256']}
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == 404 and not mine:
                return None
            why, final = f'HTTP {error.code}', error.code < 500 and error.code != 429
        except (OSError, ValueError, KeyError, TypeError) as error:
            why, final = type(error).__name__, False
        if final or attempt == ATTEMPTS:
            raise SystemExit(f'{path.name}: the off-server store failed after {attempt} attempts: {why}')
        time.sleep(2 ** attempt)


def run(url, now):
    """Newest first, so an old archive in trouble never holds up the latest one."""
    archives = sorted((path for path in BACKUPS.iterdir()
                       if NAME.fullmatch(path.name) and path.is_file() and not path.is_symlink()), reverse=True)
    result = {'checkedAt': int(now), 'archives': len(archives), 'copied': 0, 'deleted': 0}
    differing = []
    for path in archives:
        mine = identity(path)
        held = ask(url, path)
        if held is None:
            held = ask(url, path, mine)
            result['copied'] += 1
        if held != mine:
            differing.append(path.name)
        elif path != archives[0] and now - path.stat().st_mtime > KEEP:
            path.unlink()
            result['deleted'] += 1
    if differing:
        raise SystemExit('The off-server copy is not the local archive: ' + ', '.join(differing))
    return result


def main():
    result = run(address(), time.time())
    fd, name = tempfile.mkstemp(prefix='.offsite-', dir=BACKUPS)
    with os.fdopen(fd, 'w') as receipt:
        json.dump(result, receipt)
    os.replace(name, BACKUPS / 'offsite.json')
    print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    sys.exit(main())

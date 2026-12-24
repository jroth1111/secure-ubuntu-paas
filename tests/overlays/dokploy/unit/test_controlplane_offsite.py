import hashlib
import importlib.util
import json
import os
import pathlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[4] / 'overlays/dokploy/maintenance/controlplane-offsite.py'
NOW = 1_800_000_000
DAY = 86400


class Store(BaseHTTPRequestHandler):
    """Answers as the README asks of a store, with faults a test can switch on."""

    def log_message(self, *args):
        pass

    def answer(self, status, body=None):
        self.send_response(status)
        self.end_headers()
        if body:
            self.wfile.write(json.dumps(body).encode())

    def held(self):
        data = self.server.objects.get(self.path)
        return data is not None and {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}

    def do_GET(self):
        self.server.seen.append(('GET', self.path))
        if self.server.failures:
            return self.answer(self.server.failures.pop(0))
        self.answer(200, self.held()) if self.held() else self.answer(404)

    def do_PUT(self):
        self.server.seen.append(('PUT', self.path))
        data = self.rfile.read(int(self.headers['Content-Length']))
        if self.server.refuse:
            return self.answer(self.server.refuse)
        if hashlib.sha256(data).hexdigest() != self.headers['X-Content-SHA256']:
            return self.answer(400)
        self.server.objects.setdefault(self.path, data[:-1] if self.server.damage else data)
        self.answer(200, self.held())


class OffsiteTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        spec = importlib.util.spec_from_file_location('offsite', SOURCE)
        self.offsite = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.offsite)
        self.offsite.BACKUPS = self.root
        self.waits = []
        wait = mock.patch.object(self.offsite.time, 'sleep', self.waits.append)
        wait.start()
        self.addCleanup(wait.stop)
        self.store = ThreadingHTTPServer(('127.0.0.1', 0), Store)
        self.store.objects, self.store.seen, self.store.failures = {}, [], []
        self.store.refuse = self.store.damage = None
        threading.Thread(target=self.store.serve_forever, daemon=True).start()
        self.addCleanup(self.store.server_close)
        self.addCleanup(self.store.shutdown)
        self.url = f'http://127.0.0.1:{self.store.server_port}/key/controlplane'

    def archive(self, days_old, number=0):
        stamp = self.offsite.time.strftime('%Y%m%dT%H%M%SZ', self.offsite.time.gmtime(NOW - days_old * DAY))
        path = self.root / f'controlplane-{stamp}-{number:06x}.tar.gz.age'
        path.write_bytes(b'age ' + path.name.encode())
        os.utime(path, (NOW - days_old * DAY,) * 2)
        return path

    def run_it(self):
        return self.offsite.run(self.url, NOW)

    def test_everything_is_copied_and_only_copied_archives_over_thirty_days_are_deleted(self):
        old, recent, newest = self.archive(31), self.archive(29), self.archive(0)
        (self.root / 'latest.json').write_text('{}')
        (self.root / '.encrypted-x').write_text('unfinished')
        contents = {f'/key/controlplane/{path.name}': path.read_bytes() for path in (old, recent, newest)}
        self.assertEqual(self.run_it(), {'checkedAt': NOW, 'archives': 3, 'copied': 3, 'deleted': 1})
        self.assertEqual(self.store.objects, contents)
        self.assertEqual({path.name for path in self.root.iterdir()},
                         {recent.name, newest.name, 'latest.json', '.encrypted-x'})
        self.assertEqual(self.store.seen[0][1], f'/key/controlplane/{newest.name}')
        self.store.seen.clear()
        self.assertEqual(self.run_it(), {'checkedAt': NOW, 'archives': 2, 'copied': 0, 'deleted': 0})
        self.assertEqual({method for method, _ in self.store.seen}, {'GET'})

    def test_the_newest_archive_stays_however_old_it_is(self):
        older, newest = self.archive(90), self.archive(60)
        self.run_it()
        self.assertFalse(older.exists())
        self.assertTrue(newest.exists())

    def test_a_copy_that_differs_is_reported_and_its_original_kept(self):
        damaged, fine, newest = self.archive(50), self.archive(40), self.archive(0)
        self.store.objects[f'/key/controlplane/{damaged.name}'] = b'something else'
        with self.assertRaises(SystemExit) as refused:
            self.run_it()
        self.assertIn(damaged.name, str(refused.exception))
        self.assertNotIn(fine.name, str(refused.exception))
        self.assertTrue(damaged.exists())
        self.assertFalse(fine.exists())

    def test_a_store_that_loses_bytes_never_costs_the_original(self):
        old, newest = self.archive(40), self.archive(0)
        self.store.damage = True
        with self.assertRaises(SystemExit):
            self.run_it()
        self.assertTrue(old.exists() and newest.exists())

    def test_a_passing_fault_is_retried_and_a_refusal_is_not(self):
        path = self.archive(0)
        self.store.failures = [502, 429]
        self.assertEqual(self.run_it()['copied'], 1)
        self.assertEqual(self.waits, [2, 4])
        self.store.objects.clear()
        self.store.refuse = 404  # a wrong key looks like an archive the store does not hold yet
        self.store.seen.clear()
        with self.assertRaises(SystemExit) as refused:
            self.run_it()
        self.assertEqual([method for method, _ in self.store.seen], ['GET', 'PUT'])
        self.assertNotIn('/key/', str(refused.exception))
        self.assertTrue(path.exists())

    def test_an_unreachable_store_fails_without_showing_the_address(self):
        old = self.archive(40)
        self.archive(0)
        self.url = 'http://127.0.0.1:1/secret'
        with self.assertRaises(SystemExit) as refused:
            self.run_it()
        self.assertNotIn('secret', str(refused.exception))
        self.assertEqual(len(self.waits), self.offsite.ATTEMPTS - 1)
        self.assertTrue(old.exists())

    def test_the_config_must_be_private_and_its_address_is_never_shown(self):
        self.offsite.CONFIG = self.root / 'offsite.json'
        self.offsite.CONFIG.write_text(json.dumps({'url': 'http://store.invalid/secret'}))
        real = self.offsite.CONFIG.lstat()
        for mode, owner in ((0o644, 0), (0o600, 1000), (0o600, 0)):
            metadata = mock.Mock(st_mode=real.st_mode & ~0o777 | mode, st_uid=owner)
            with mock.patch.object(pathlib.Path, 'lstat', return_value=metadata), self.assertRaises(SystemExit) as refused:
                self.offsite.address()
            self.assertNotIn('secret', str(refused.exception))

    def test_only_a_whole_run_leaves_a_receipt(self):
        self.archive(0)
        with mock.patch.object(self.offsite, 'address', return_value=self.url), mock.patch('builtins.print'):
            self.store.refuse = 403
            with self.assertRaises(SystemExit):
                self.offsite.main()
            self.assertFalse((self.root / 'offsite.json').exists())
            self.store.refuse = None
            self.offsite.main()
        self.assertEqual(json.loads((self.root / 'offsite.json').read_text())['copied'], 1)


if __name__ == '__main__':
    unittest.main()

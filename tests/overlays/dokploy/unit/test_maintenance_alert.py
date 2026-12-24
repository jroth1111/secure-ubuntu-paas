import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[4] / 'overlays/dokploy/maintenance/maintenance-alert.py'
NOW = 1_800_000_000
HOUR = 3600


class AlertTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        spec = importlib.util.spec_from_file_location('alert', SOURCE)
        self.alert = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.alert)
        self.alert.STATE = self.root
        self.alert.MEMORY = self.root / 'maintenance-alert/state.json'
        self.alert.OFFSITE = self.root / 'offsite-config.json'
        self.alert.OFFSITE.write_text('{}')
        self.alert.webhook = lambda: 'https://alerts.invalid/key/alert'
        self.sent = []
        self.alert.send = lambda url, body: self.sent.append(body)
        self.validate = 'Result=success\nExecMainExitTimestamp=@%d\n' % NOW
        shown = mock.patch('subprocess.check_output', side_effect=lambda *a, **k: self.validate)
        shown.start()
        self.addCleanup(shown.stop)
        (self.root / 'controlplane-backups').mkdir()
        (self.root / 'vulnerability-scans').mkdir()
        self.succeed(NOW)

    def succeed(self, at, jobs=('update', 'backup', 'offsite', 'scan', 'validate')):
        if 'update' in jobs:
            (self.root / 'dokploy-update-state').write_text(f'last_check_epoch={at}\nupdated=true\n')
        if 'backup' in jobs:
            archive = self.root / 'controlplane-backups/controlplane-1.tar.gz.age'
            archive.write_text('x')
            os.utime(archive, (at, at))
        if 'offsite' in jobs:
            (self.root / 'controlplane-backups/offsite.json').write_text(json.dumps({'checkedAt': at}))
        if 'scan' in jobs:
            stamp = self.alert.datetime.datetime.fromtimestamp(at, self.alert.datetime.timezone.utc).isoformat()
            (self.root / 'vulnerability-scans/summary.json').write_text(json.dumps({'checkedAt': stamp}))
        if 'validate' in jobs:
            self.validate = f'Result=success\nExecMainExitTimestamp=@{at}\n'

    def test_quiet_while_every_job_succeeds(self):
        self.alert.main(NOW + 29 * HOUR)
        self.assertEqual(self.sent, [])

    def test_each_job_is_reported_once_after_a_day_then_weekly_then_when_it_recovers(self):
        for job in self.alert.JOBS:
            with self.subTest(job):
                self.alert.MEMORY.unlink(missing_ok=True)
                self.sent.clear()
                self.succeed(NOW)
                later = NOW + 31 * HOUR
                self.succeed(later, set(self.alert.JOBS) - {job})
                self.alert.main(later)
                self.alert.main(later + HOUR)
                self.assertEqual(len(self.sent), 1)
                self.assertIn(self.alert.JOBS[job][0], self.sent[0]['subject'])
                self.assertIn('journalctl -u ' + self.alert.JOBS[job][1], self.sent[0]['text'])
                week = later + 8 * 24 * HOUR
                self.succeed(week, set(self.alert.JOBS) - {job})
                self.alert.main(week)
                self.assertEqual(len(self.sent), 2)
                self.succeed(week)
                self.alert.main(week + HOUR)
                self.alert.main(week + 2 * HOUR)
                self.assertEqual(len(self.sent), 3)
                self.assertIn('working again', self.sent[2]['subject'])

    def test_a_second_failing_job_is_reported_at_once(self):
        later = NOW + 31 * HOUR
        self.succeed(later, {'backup', 'offsite', 'scan', 'validate'})
        self.alert.main(later)
        self.succeed(later + 31 * HOUR, {'offsite', 'scan', 'validate'})
        self.alert.main(later + 31 * HOUR)
        self.assertEqual(len(self.sent), 2)
        self.assertIn('backup', self.sent[1]['subject'])

    def test_a_failed_server_check_counts_from_its_last_success(self):
        self.alert.main(NOW + HOUR)
        later = NOW + 31 * HOUR
        self.succeed(later, {'update', 'backup', 'offsite', 'scan'})
        self.validate = f'Result=exit-code\nExecMainExitTimestamp=@{later}\n'
        self.alert.main(later)
        self.assertIn('server security check', self.sent[0]['subject'])

    def test_a_server_without_an_off_server_store_is_not_reported_for_it(self):
        self.alert.OFFSITE.unlink()
        self.alert.main(NOW)
        later = NOW + 31 * HOUR
        self.succeed(later, {'update', 'backup', 'scan', 'validate'})
        self.alert.main(later)
        self.assertEqual(self.sent, [])

    def test_missing_or_damaged_results_count_from_the_first_look(self):
        (self.root / 'dokploy-update-state').unlink()
        (self.root / 'vulnerability-scans/summary.json').write_text('{')
        self.validate = 'Result=success\nExecMainExitTimestamp=\n'
        self.alert.main(NOW)
        self.assertEqual(self.sent, [])
        self.alert.main(NOW + 31 * HOUR)
        self.assertEqual(len(self.sent), 1)
        for name in ('update', 'scan', 'check'):
            self.assertIn(name, self.sent[0]['subject'])

    def test_a_message_that_did_not_go_out_is_tried_again(self):
        later = NOW + 31 * HOUR
        send = self.alert.send
        self.alert.send = mock.Mock(side_effect=OSError('down'))
        with self.assertRaises(OSError):
            self.alert.main(later)
        self.alert.send = send
        self.alert.main(later + HOUR)
        self.assertEqual(len(self.sent), 1)

    def test_the_config_must_be_private_and_its_address_is_never_shown(self):
        spec = importlib.util.spec_from_file_location('fresh', SOURCE)
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        fresh.CONFIG = self.root / 'alert.json'
        fresh.CONFIG.write_text(json.dumps({'webhook': 'http://alerts.invalid/secret'}))
        real = fresh.CONFIG.lstat()
        for mode, owner in ((0o644, 0), (0o600, 1000), (0o600, 0)):
            metadata = mock.Mock(st_mode=real.st_mode & ~0o777 | mode, st_uid=owner)
            with mock.patch.object(pathlib.Path, 'lstat', return_value=metadata), self.assertRaises(SystemExit) as refused:
                fresh.webhook()
            self.assertNotIn('secret', str(refused.exception))


if __name__ == '__main__':
    unittest.main()

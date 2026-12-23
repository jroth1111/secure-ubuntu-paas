import ast
import os
import pathlib
import subprocess
import tempfile
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[4] / 'overlays/dokploy/maintenance/controlplane-backup.py'
IDENTITY = ['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false',
            '-c', 'init.defaultBranch=main', '-c', 'protocol.file.allow=always']


def load():
    """The script backs up on import, so take only the function under test."""
    wanted = [node for node in ast.parse(SOURCE.read_text()).body
              if isinstance(node, ast.FunctionDef) and node.name == 'recoverable_files']
    namespace = {'os': os, 'subprocess': subprocess}
    exec(compile(ast.Module(wanted, []), str(SOURCE), 'exec'), namespace)
    return namespace['recoverable_files']


class RecoverableFilesTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name).resolve()
        self.origin = self.root / 'origin'
        self.config = self.root / 'config'
        self.checkout = self.config / 'compose/app/code'
        self.origin.mkdir()
        self.git(self.origin, 'init', '-q')
        (self.origin / 'main.py').write_text('print(1)\n')
        (self.origin / 'compose.yml').write_text('services: {}\n')
        (self.origin / 'na me.txt').write_text('x\n')
        self.git(self.origin, 'add', '-A')
        self.git(self.origin, 'commit', '-qm', 'one')
        self.checkout.parent.mkdir(parents=True)
        self.git(self.root, 'clone', '-q', '--depth', '1', 'file://' + str(self.origin), str(self.checkout))
        self.recoverable = load()

    def git(self, where, *args):
        return subprocess.run(['git', *IDENTITY, '-C', str(where), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()

    def names(self):
        files, commits = self.recoverable(self.config)
        return {path.relative_to(self.checkout).as_posix() for path in files}, commits

    def test_unchanged_source_is_left_out_and_its_commit_is_recorded(self):
        names, commits = self.names()
        self.assertEqual(names, {'main.py', 'compose.yml', 'na me.txt'})
        self.assertEqual(commits, {'compose/app/code': self.git(self.checkout, 'rev-parse', 'HEAD')})

    def test_a_permission_change_alone_does_not_keep_a_file(self):
        (self.origin / 'main.py').chmod(0o755)
        self.git(self.origin, 'commit', '-qam', 'executable')
        self.git(self.checkout, 'pull', '-q')
        (self.checkout / 'main.py').chmod(0o600)
        self.assertEqual(self.git(self.checkout, 'diff', '--name-only', 'HEAD'), 'main.py')
        self.assertIn('main.py', self.names()[0])

    def test_untracked_edited_and_staged_files_are_kept(self):
        (self.checkout / '.env').write_text('KEY=value\n')
        (self.checkout / 'compose.yml').write_text('services: {edited: {}}\n')
        (self.checkout / 'main.py').write_text('print(2)\n')
        self.git(self.checkout, 'add', 'main.py')
        self.assertEqual(self.names()[0], {'na me.txt'})

    def test_a_commit_the_remote_lacks_keeps_every_file(self):
        (self.checkout / 'main.py').write_text('print(3)\n')
        self.git(self.checkout, 'commit', '-qam', 'only here')
        self.assertEqual(self.recoverable(self.config), (set(), {}))

    def test_a_broken_checkout_keeps_every_file(self):
        (self.checkout / '.git/HEAD').write_text('broken\n')
        self.assertEqual(self.recoverable(self.config), (set(), {}))

    def test_a_folder_without_checkouts_keeps_every_file(self):
        self.assertEqual(self.recoverable(self.origin / '.git/refs'), (set(), {}))


if __name__ == '__main__':
    unittest.main()

import ast
import json
import pathlib
import re
import tempfile
import types
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[4] / 'overlays/dokploy/maintenance/paas-build.py'
REPOSITORY = 'local/paas-dokploy-hardened'


def identity(number):
    return 'sha256:' + f'{number:064x}'


class ImageRetentionTests(unittest.TestCase):
    """Six builds exist: 1 to 5 are pinned, 6 lost its pin in an earlier run."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = pathlib.Path(folder.name)
        self.pins = {f'paas-image-pin-dokploy-{number:020x}': (f'2026-01-0{number}', identity(number)) for number in range(1, 6)}
        self.images = [f'{identity(number)} sha-{number:064x}' for number in range(1, 7)]
        self.live = identity(5)
        self.removed_pins, self.removed_images = [], []
        wanted = [node for node in ast.parse(SOURCE.read_text()).body
                  if isinstance(node, ast.FunctionDef) and node.name in ('bound_keepers', 'prune_images')]
        self.build = {'json': json, 're': re, 'root': self.root, 'component': 'dokploy', 'output': self.output,
                      'call': lambda *args: self.removed_pins.append(args[-1]),
                      'subprocess': types.SimpleNamespace(DEVNULL=None, run=self.run_command)}
        exec(compile(ast.Module(wanted, []), str(SOURCE), 'exec'), self.build)

    def run_command(self, args, **_):
        self.assertEqual(args[:3], ['docker', 'image', 'rm'])
        self.assertNotIn('-f', args)
        self.removed_images.append(args[3])

    def output(self, *args):
        if args[1:3] == ('image', 'ls'):
            self.assertEqual(args[-1], REPOSITORY)
            return '\n'.join(self.images)
        if args[1:3] == ('ps', '-q'):
            return 'live'
        if args[1:3] == ('ps', '-a'):
            return '\n'.join(self.pins)
        self.assertEqual(args[1], 'inspect')
        if args[-1] == 'live':
            return self.live
        return self.pins[args[-1]][0 if 'Created' in args[3] else 1]

    def test_images_without_a_pin_are_removed_and_the_newest_three_stay(self):
        self.build['bound_keepers'](identity(5))
        self.assertEqual(self.removed_pins, [f'paas-image-pin-dokploy-{number:020x}' for number in (1, 2)])
        self.assertEqual(self.removed_images, [f'{REPOSITORY}:sha-{number:064x}' for number in (1, 2, 6)])

    def test_the_live_and_rollback_images_stay_however_old_they_are(self):
        self.live = identity(1)
        rollback = f'{REPOSITORY}:sha-{2:064x}'
        (self.root / 'update-state.json').write_text(json.dumps({'previousImages': {'dokploy': rollback}}))
        self.build['bound_keepers'](identity(5))
        self.assertEqual(self.removed_pins, [])
        self.assertEqual(self.removed_images, [f'{REPOSITORY}:sha-{6:064x}'])

    def test_a_failed_build_is_removed_and_foreign_tags_are_not(self):
        self.images = [identity(7) + ' build-0123456789abcdef', identity(8) + ' keep-me', identity(9) + ' <none>']
        self.build['bound_keepers'](identity(5))
        self.assertEqual(self.removed_images, [REPOSITORY + ':build-0123456789abcdef'])

    def test_an_unreadable_update_state_removes_nothing(self):
        (self.root / 'update-state.json').write_text('{')
        self.build['bound_keepers'](identity(5))
        self.assertEqual((self.removed_pins, self.removed_images), ([], []))


if __name__ == '__main__':
    unittest.main()

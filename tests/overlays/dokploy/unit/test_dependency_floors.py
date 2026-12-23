import json
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[4]
HELPERS = ROOT / 'overlays/dokploy/maintenance'


class FloorsTests(unittest.TestCase):
    def test_rejects_vulnerable_version_and_accepts_newer_without_downgrade(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            modules = root / 'node_modules/pkg'
            modules.mkdir(parents=True)
            manifest = root / 'floors.json'
            manifest.write_text(json.dumps({'vite@>=7.0.0 <7.3.5': '7.3.5'}))
            for version, success in [('7.3.1', False), ('7.3.5', True), ('7.4.0', True)]:
                (modules / 'package.json').write_text(json.dumps({'name': 'vite', 'version': version}))
                result = subprocess.run(['node', str(HELPERS / 'verify-floors.cjs'),
                    str(root / 'node_modules'), str(manifest)], capture_output=True)
                self.assertEqual(result.returncode == 0, success)


if __name__ == '__main__':
    unittest.main()

"""Exercise the exact SSH upload inventory without installed module fallbacks."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NetworkFixtureImports(unittest.TestCase):
    def test_uploaded_pasta_fixture_imports_without_installed_module(self):
        robot = (ROOT / 'tests/ns8/vaultwarden.robot').read_text()
        section = robot.split('Pasta gateway regression with trusted test certificate\n', 1)[1]
        section = section.split('\nRevocation timer and authenticated admin pages', 1)[0]
        uploads = re.findall(r'SSHLibrary\.Put File\s+(\S+)\s+(\S+)', section)
        self.assertTrue(uploads)
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            for source, target in uploads:
                source = Path(source.replace('${CURDIR}', str(ROOT / 'tests/ns8')))
                target = Path(target.replace('${fixture}', str(fixture)))
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            run = fixture / 'tests/network/run.py'
            result = subprocess.run([sys.executable, '-I', '-S', '-c',
                'import runpy,sys; runpy.run_path(sys.argv[1], run_name="fixture_import")', str(run)],
                cwd=directory, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()

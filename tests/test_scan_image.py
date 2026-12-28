"""scan-image must be able to delete its own vulnerability database cache under Docker."""
import os
import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / ".github/scripts/scan-image"

FAKE_ENGINE = """#!/bin/bash
printf '%s\\n' "$@" > "$ARGS_LOG"
for a in "$@"; do
  case "$a" in
    *:/work) work="${a%:/work}" ;;
    *:/cache) cache="${a%:/cache}" ;;
  esac
done
mkdir -p "$cache/db"
echo '{}' > "$cache/db/metadata.json"
echo '{"Trivy": {"Version": "0"}}' > "$work/report-1.json"
"""


class ScanImageUserTests(unittest.TestCase):
    def run_scan(self, engine):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            fake = tmp / engine
            fake.write_text(FAKE_ENGINE)
            fake.chmod(0o755)
            work = tmp / "work"
            work.mkdir()
            (work / "image-1.tar").write_bytes(b"x")
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", TRIVY_IMAGE="trivy@sha256:0",
                       CONTAINER_ENGINE=engine, ARGS_LOG=str(tmp / "args"))
            subprocess.run(["bash", str(SCRIPT), str(work), "1"], env=env, check=True, capture_output=True)
            return (tmp / "args").read_text().splitlines()

    def test_docker_scanner_runs_as_the_calling_user(self):
        # a root scanner leaves a root-owned database behind; the cleanup trap then fails the gate
        args = self.run_scan("docker")
        self.assertEqual(args[args.index("--user") + 1], f"{os.getuid()}:{os.getgid()}")

    def test_rootless_podman_keeps_the_container_user(self):
        self.assertNotIn("--user", self.run_scan("podman"))


if __name__ == "__main__":
    unittest.main()

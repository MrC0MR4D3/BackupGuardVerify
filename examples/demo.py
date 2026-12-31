"""Run a safe fictional backup integrity demo in a temporary directory."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.run([sys.executable, "-m", "backupguard_verify", *map(str, args)],
                          capture_output=True, text=True, check=False, timeout=15)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="backupguard-example-") as temp:
        root = Path(temp)
        source, restored = root / "source", root / "restored"
        for folder in (source, restored):
            (folder / "docs").mkdir(parents=True)
            (folder / "docs" / "demo.txt").write_bytes(b"Fictional inventory backup example.\n")
        (source / "sample.txt").write_bytes(b"Hello from a fictional report.\n")
        (restored / "sample.txt").write_bytes(b"Changed fictional report content.\n")
        capture = run("capture", source)
        if capture.returncode != 0:
            print(capture.stderr, file=sys.stderr)
            return 2
        manifest = root / "manifest.json"
        manifest.write_text(capture.stdout, encoding="utf-8")
        verify = run("verify", manifest, restored)
        if verify.returncode != 1:
            print(verify.stderr, file=sys.stderr)
            return 2
        report = json.loads(verify.stdout)
        assert report["summary"]["changed"] == 1
        print(verify.stdout, end="")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

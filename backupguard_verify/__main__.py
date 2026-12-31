"""CLI: capture a manifest, then verify a restored copy."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import ReviewError, capture, compare, load_manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only backup content verification.")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("capture", help="write a stable tree's SHA-256 manifest to stdout")
    create.add_argument("directory", type=Path)
    verify = sub.add_parser("verify", help="compare a separate restored directory to a manifest")
    verify.add_argument("manifest", type=Path)
    verify.add_argument("directory", type=Path)
    verify.add_argument("--summary-only", action="store_true", help="omit path values")
    args = parser.parse_args(argv)
    try:
        if args.command == "capture":
            result = capture(args.directory)
            print(json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
            return 0
        expected = load_manifest(args.manifest)
        actual = capture(args.directory)
        report = compare(expected, actual, args.summary_only)
        print(json.dumps(report, indent=2, ensure_ascii=True))
        return 0 if report["matches"] else 1
    except ReviewError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

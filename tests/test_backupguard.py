import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from backupguard_verify.core import (ReviewError, _same_across_views, capture, compare, load_manifest)


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.source = self.parent / "source"
        self.source.mkdir()
        self.restore = self.parent / "restored"
        self.manifest = self.parent / "manifest.json"

    def put(self, path, value, location=None):
        file = (location or self.source) / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(value)
        return file

    def clone(self):
        shutil.copytree(self.source, self.restore)
        return self.restore

    def store(self, value):
        self.manifest.write_text(json.dumps(value), encoding="utf-8")
        return self.manifest

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "backupguard_verify", *map(str,args)],
                              capture_output=True, text=True, timeout=20, check=False)

    def test_exact_match(self):
        self.put("a.txt", b"content")
        self.put("dir/b.txt", b"content2")
        (self.source / "empty").mkdir()
        expected = capture(self.source)
        result = compare(expected, capture(self.clone()))
        self.assertTrue(result["matches"])
        self.assertEqual(result["summary"]["unchanged"], 4)

    def test_digest_matches_reference(self):
        data = bytes(range(256)) * 1024
        self.put("bytes.bin", data)
        with patch("backupguard_verify.core.CHUNK_SIZE", 17):
            item = capture(self.source)["entries"]["bytes.bin"]
        self.assertEqual(item, {"kind":"file", "size":len(data),
                                "sha256": hashlib.sha256(data).hexdigest()})

    def test_empty_file(self):
        self.put("empty.bin", b"")
        item = capture(self.source)["entries"]["empty.bin"]
        self.assertEqual(item["size"], 0)
        self.assertEqual(item["sha256"], hashlib.sha256(b"").hexdigest())

    def test_empty_tree(self):
        self.assertTrue(compare(capture(self.source), capture(self.clone()))["matches"])

    def test_unicode_names(self):
        self.put("বাংলা/é.txt", b"a")
        report = compare(capture(self.source), capture(self.clone()))
        self.assertTrue(report["matches"])

    def test_same_size_content_corruption(self):
        self.put("report.txt", b"ABC")
        before = capture(self.source)
        self.clone()
        self.put("report.txt", b"ABD", self.restore)
        report = compare(before, capture(self.restore))
        self.assertFalse(report["matches"])
        self.assertEqual(report["changed"], [{"path":"report.txt","reasons":["content_changed"]}])

    def test_size_change(self):
        self.put("report.txt", b"x")
        before = capture(self.source)
        self.clone()
        self.put("report.txt", b"longer", self.restore)
        self.assertEqual(compare(before, capture(self.restore))["changed"][0]["reasons"],
                         ["size_changed", "content_changed"])

    def test_missing_extra(self):
        self.put("missing.txt", b"gone")
        before = capture(self.source)
        self.clone()
        (self.restore / "missing.txt").unlink()
        self.put("extra.txt", b"new", self.restore)
        report = compare(before, capture(self.restore))
        self.assertEqual(report["missing"], ["missing.txt"])
        self.assertEqual(report["extra"], ["extra.txt"])

    def test_missing_empty_directory(self):
        (self.source / "empty").mkdir()
        before = capture(self.source)
        self.clone()
        (self.restore / "empty").rmdir()
        self.assertEqual(compare(before, capture(self.restore))["missing"], ["empty"])

    def test_entry_type_change(self):
        self.put("item", b"file")
        before = capture(self.source)
        self.clone()
        (self.restore / "item").unlink()
        (self.restore / "item").mkdir()
        self.assertEqual(compare(before, capture(self.restore))["changed"],
                         [{"path":"item","reasons":["type_changed"]}])

    def test_summary_hides_relative_paths(self):
        self.put("private-marker.txt", b"private")
        before = capture(self.source)
        self.clone()
        (self.restore / "private-marker.txt").unlink()
        report = json.dumps(compare(before, capture(self.restore), True))
        self.assertNotIn("private-marker", report)
        self.assertNotIn(hashlib.sha256(b"private").hexdigest(), report)
        self.assertEqual(json.loads(report)["summary"]["missing"], 1)

    def test_manifest_round_trip(self):
        self.put("x", b"abc")
        expected = capture(self.source)
        restored = load_manifest(self.store(expected))
        self.assertEqual(restored, expected)

    def test_duplicate_json_keys(self):
        self.manifest.write_text('{"schema_version":1,"schema_version":1,"algorithm":"sha256","entries":{}}')
        with self.assertRaisesRegex(ReviewError, "duplicate"):
            load_manifest(self.manifest)

    def test_bad_json_and_constant(self):
        for value in (b"\xff", b"{", b'{"schema_version":NaN}'):
            self.manifest.write_bytes(value)
            with self.subTest(value=value), self.assertRaises(ReviewError):
                load_manifest(self.manifest)

    def test_unsafe_manifest_paths(self):
        for name in ("../x", "/absolute", "a//b", "a/./b", "C:/Windows", "a\\b", "name\x00"):
            bad = {"schema_version":1, "algorithm":"sha256", "entries":{name:{"kind":"directory"}}}
            with self.subTest(name=name), self.assertRaises(ReviewError):
                load_manifest(self.store(bad))

    def test_invalid_manifest_entries(self):
        for entry in ({"kind":"other"}, {"kind":"file","size":True,"sha256":"a"*64},
                      {"kind":"file","size":-1,"sha256":"a"*64},
                      {"kind":"file","size":0,"sha256":"BAD"},
                      {"kind":"directory","size":0}):
            bad = {"schema_version":1,"algorithm":"sha256","entries":{"x":entry}}
            with self.subTest(entry=entry), self.assertRaises(ReviewError):
                load_manifest(self.store(bad))

    def test_invalid_manifest_schema(self):
        for m in ({}, {"schema_version":True,"algorithm":"sha256","entries":{}},
                  {"schema_version":2,"algorithm":"sha256","entries":{}},
                  {"schema_version":1,"algorithm":"md5","entries":{}}):
            with self.subTest(m=m), self.assertRaises(ReviewError):
                load_manifest(self.store(m))

    def test_missing_manifest_parent(self):
        bad = {"schema_version":1,"algorithm":"sha256",
               "entries":{"a/b":{"kind":"directory"}}}
        with self.assertRaisesRegex(ReviewError, "parent"):
            load_manifest(self.store(bad))

    def test_manifest_size_limit(self):
        self.store(capture(self.source))
        with patch("backupguard_verify.core.MAX_MANIFEST_BYTES", 5):
            with self.assertRaisesRegex(ReviewError, "exceeds"):
                load_manifest(self.manifest)

    def test_tree_limit(self):
        self.put("one", b"a")
        self.put("two", b"b")
        with patch("backupguard_verify.core.MAX_ENTRIES", 1):
            with self.assertRaisesRegex(ReviewError, "entries"):
                capture(self.source)

    def test_missing_root_and_non_dir(self):
        with self.assertRaises(ReviewError):
            capture(self.parent / "not-there")
        with self.assertRaisesRegex(ReviewError, "root"):
            capture(self.put("a", b""))

    def test_symlink_rejected(self):
        outside = self.parent / "outside"
        outside.write_bytes(b"outside-secret")
        try:
            (self.source / "link").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this test host")
        with self.assertRaisesRegex(ReviewError, "link"):
            capture(self.source)

    def test_root_symlink_rejected(self):
        link = self.parent / "root-link"
        try:
            link.symlink_to(self.source, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this test host")
        with self.assertRaisesRegex(ReviewError, "link"):
            capture(link)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO unavailable on this test host")
    def test_special_file_rejected_without_waiting(self):
        os.mkfifo(self.source / "pipe")
        with self.assertRaisesRegex(ReviewError, "special"):
            capture(self.source)

    def test_windows_ctime_difference_preserves_identity(self):
        file = self.put("stable", b"stable")
        st = file.lstat()
        attrs = {key: getattr(st, key) for key in
                 ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")}
        path_view = SimpleNamespace(**attrs, st_birthtime_ns=100)
        descriptor_view = SimpleNamespace(**(attrs | {"st_ctime_ns": attrs["st_ctime_ns"] + 100}),
                                          st_birthtime_ns=100)
        with patch("backupguard_verify.core.IS_WINDOWS", True):
            self.assertTrue(_same_across_views(path_view, descriptor_view))
            for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_birthtime_ns"):
                changed = SimpleNamespace(**vars(descriptor_view))
                setattr(changed, key, getattr(changed, key) + 1)
                with self.subTest(field=key):
                    self.assertFalse(_same_across_views(path_view, changed))

    def test_non_windows_ctime_mismatch_rejected(self):
        file = self.put("stable", b"stable")
        st = file.lstat()
        attrs = {key: getattr(st, key) for key in
                 ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")}
        with patch("backupguard_verify.core.IS_WINDOWS", False):
            self.assertFalse(_same_across_views(SimpleNamespace(**attrs),
                SimpleNamespace(**(attrs | {"st_ctime_ns": attrs["st_ctime_ns"] + 1}))))

    def test_descriptor_change_during_hash_still_rejected(self):
        self.put("stable", b"stable")
        real_fstat = os.fstat
        calls = 0

        def changing(fd):
            nonlocal calls
            st = real_fstat(fd)
            calls += 1
            if calls == 2:
                attrs = {key: getattr(st, key) for key in
                         ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")}
                attrs["st_ctime_ns"] += 1
                return SimpleNamespace(**attrs)
            return st

        with patch("backupguard_verify.core.os.fstat", side_effect=changing):
            with self.assertRaisesRegex(ReviewError, "file changed during hashing"):
                capture(self.source)

    def test_read_only_captured_file(self):
        file = self.put("data.txt", b"keep")
        original = file.read_bytes()
        st = file.stat()
        capture(self.source)
        self.assertEqual(file.read_bytes(), original)
        self.assertEqual(file.stat().st_mtime_ns, st.st_mtime_ns)

    def test_cli_match_zero(self):
        self.put("stuff", b"abc")
        proc = self.cli("capture", self.source)
        self.assertEqual(proc.returncode, 0)
        self.manifest.write_text(proc.stdout, encoding="utf-8")
        result = self.cli("verify", self.manifest, self.clone())
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout)["matches"])

    def test_cli_mismatch_one(self):
        self.put("stuff", b"abc")
        self.store(capture(self.source))
        self.clone()
        self.put("stuff", b"xyz", self.restore)
        result = self.cli("verify", self.manifest, self.restore, "--summary-only")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("stuff", result.stdout)

    def test_cli_invalid_two_no_path_leak(self):
        result = self.cli("capture", self.parent / "private-marker")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("private-marker", result.stderr)

if __name__ == "__main__":
    unittest.main()

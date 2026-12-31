import gzip
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET

import wp_preflight as w


SCRIPT = Path(w.__file__).resolve()
WP = "http://wordpress.org/export/1.2/"
NS = "{" + WP + "}"


def item(pid=1, kind="post", parent=0, attached=None, content=None, url=None):
    el = ET.Element("item")
    for tag, val in (("post_id", pid), ("post_type", kind), ("post_parent", parent)):
        ET.SubElement(el, NS + tag).text = str(val)
    if attached is not None:
        meta = ET.SubElement(el, NS + "postmeta")
        ET.SubElement(meta, NS + "meta_key").text = "_wp_attached_file"
        ET.SubElement(meta, NS + "meta_value").text = attached
    if content is not None:
        ET.SubElement(el, w.CONTENT).text = content
    if url is not None:
        ET.SubElement(el, NS + "attachment_url").text = url
    return el


def wxr(path, *items):
    rss = ET.Element("rss", {"version": "2.0"})
    channel = ET.SubElement(rss, "channel")
    ET.SubElement(channel, NS + "wxr_version").text = "1.2"
    ET.SubElement(channel, NS + "base_site_url").text = "https://example.test/blog"
    channel.extend(items)
    ET.ElementTree(rss).write(path, encoding="utf-8", xml_declaration=True)


class Preflight(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.wxr = self.root / "sample.xml"
        self.uploads = self.root / "uploads"
        self.uploads.mkdir()
        (self.uploads / "2026").mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, *args, expected=0):
        obj = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                             capture_output=True, text=True, timeout=15)
        self.assertEqual(obj.returncode, expected, obj.stderr + obj.stdout)
        return json.loads(obj.stdout)

    def audit(self, *items, expected=0, opts=()):
        wxr(self.wxr, *items)
        return self.run_cli("--wxr", self.wxr, "--uploads", self.uploads,
                            *opts, expected=expected)

    def codes(self, r):
        return {f["code"] for f in r["findings"]}

    def file(self, name, data=b'fixture'):
        (self.uploads / name).write_bytes(data)

    def test_clean_export_and_same_site_links(self):
        self.file("2026/a.jpg")
        r = self.audit(item(1), item(2, "attachment", 1, "2026/a.jpg"),
                       item(3, content='<img src="https://example.test/blog/wp-content/uploads/2026/a.jpg?version=1">'))
        self.assertEqual(r["checks"]["wxr"]["local_media_present"], 1)
        self.assertEqual(r["checks"]["wxr"]["content_refs_checked"], 1)
        self.assertEqual(r["status"], "pass")

    def test_external_url_ignored(self):
        r = self.audit(item(content='<img src="https://external.invalid/wp-content/uploads/no.png">'))
        self.assertEqual(r["checks"]["wxr"]["content_refs_checked"], 0)

    def test_missing_attachment(self):
        r = self.audit(item(1, "attachment", attached="2026/no.jpg"), expected=1)
        self.assertIn("attachment_media_missing", self.codes(r))

    def test_missing_content_ref(self):
        r = self.audit(item(content='<a href="/blog/wp-content/uploads/2026/no.pdf">file</a>'), expected=1)
        self.assertIn("content_media_missing", self.codes(r))

    def test_percent_encoded_url(self):
        self.file("2026/a b.png")
        self.audit(item(content='<img src="/wp-content/uploads/2026/a%20b.png">'))

    def test_unsafe_attachment(self):
        r = self.audit(item(1, "attachment", attached="../secret"), expected=2)
        self.assertIn("unsafe_media_path", self.codes(r))

    def test_encoded_traversal(self):
        r = self.audit(item(content='<img src="/wp-content/uploads/%2e%2e/secret">'), expected=2)
        self.assertIn("unsafe_media_path", self.codes(r))

    def test_dangling_parent(self):
        r = self.audit(item(parent=999), expected=1)
        self.assertIn("parent_not_in_export", self.codes(r))

    def test_duplicate_ids(self):
        r = self.audit(item(), item(), expected=2)
        self.assertIn("duplicate_post_id", self.codes(r))

    def test_self_parent(self):
        r = self.audit(item(parent=1), expected=2)
        self.assertIn("self_parent", self.codes(r))

    def test_duplicate_paths(self):
        self.file("2026/a.jpg")
        r = self.audit(item(1,"attachment", attached="2026/a.jpg"),
                       item(2,"attachment", attached="2026/a.jpg"), expected=1)
        self.assertIn("shared_or_colliding_attachment_path", self.codes(r))

    def test_hash_duplicate_content(self):
        self.file("2026/a.jpg")
        self.file("2026/b.jpg")
        r = self.audit(item(1,"attachment", attached="2026/a.jpg"),
                       item(2,"attachment", attached="2026/b.jpg"),
                       opts=("--hash-media",), expected=1)
        self.assertEqual(r["checks"]["wxr"]["duplicate_content_groups"], 1)

    def test_different_hashes(self):
        self.file("2026/a.jpg", b'a')
        self.file("2026/b.jpg", b'b')
        r = self.audit(item(1,"attachment", attached="2026/a.jpg"),
                       item(2,"attachment", attached="2026/b.jpg"),
                       opts=("--hash-media",))
        self.assertEqual(r["checks"]["wxr"]["hashed_files"], 2)

    def test_media_hash_budget(self):
        self.file("2026/large.jpg", b'x' * (w.MIB + 1))
        r = self.audit(item(1,"attachment", attached="2026/large.jpg"),
                       opts=("--hash-media","--max-expanded-mib","1"), expected=1)
        self.assertIn("media_hash_incomplete", self.codes(r))

    def test_attachment_url_fallback(self):
        self.file("2026/a.jpg")
        self.audit(item(1, "attachment", url="https://example.test/blog/wp-content/uploads/2026/a.jpg"))

    def test_attachments_not_supplied(self):
        wxr(self.wxr, item())
        r = self.run_cli("--wxr", self.wxr, expected=1)
        self.assertIn("uploads_not_supplied_media_unverified", self.codes(r))

    def test_symlink_media(self):
        link = self.uploads / "2026" / "link"
        outside = self.root / "outside"
        outside.write_bytes(b'private')
        try:
            link.symlink_to(outside)
        except OSError:
            self.skipTest("symlinks not available")
        r = self.audit(item(1, "attachment", attached="2026/link"), expected=2)
        self.assertIn("attachment_media_unsafe", self.codes(r))

    def test_xml_dtd_rejected(self):
        self.wxr.write_text('<!DOCTYPE rss [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss>&x;</rss>')
        r = self.run_cli("--wxr", self.wxr, expected=2)
        self.assertIn("wxr_unsafe_xml", self.codes(r))

    def test_xml_utf16_rejected(self):
        self.wxr.write_bytes('<?xml version="1.0" encoding="UTF-16"?><rss/>'.encode("utf-16"))
        r = self.run_cli("--wxr", self.wxr, expected=2)
        self.assertEqual(r["status"], "error")

    def test_xml_size_limit(self):
        self.wxr.write_bytes(b" " * (w.MIB + 1))
        r = self.run_cli("--wxr", self.wxr, "--max-xml-mib", "1", expected=2)
        self.assertIn("wxr_size_limit", self.codes(r))

    def test_not_wxr(self):
        self.wxr.write_text("<rss><channel/></rss>")
        r = self.run_cli("--wxr", self.wxr, expected=2)
        self.assertIn("wxr_version_missing_or_unsupported", self.codes(r))

    def test_zip_and_gzip_valid(self):
        z = self.root / "backup.zip"
        g = self.root / "database.gz"
        with zipfile.ZipFile(z, "w") as archive:
            archive.writestr("uploads/a.txt", "fake")
        with gzip.open(g, "wb") as file:
            file.write(b"-- illustrative SQL")
        r = self.run_cli("--backup", z, "--backup", g)
        self.assertTrue(all(b["complete"] for b in r["checks"]["backups"]))

    def test_bad_zip_path(self):
        z = self.root / "backup.zip"
        with zipfile.ZipFile(z,"w") as archive:
            archive.writestr("../out.txt", "not extracted")
        r = self.run_cli("--backup", z, expected=2)
        self.assertIn("archive_unsafe_path", self.codes(r))
        self.assertFalse((self.root.parent/"out.txt").exists())

    def test_zip_empty(self):
        z = self.root / "backup.zip"
        with zipfile.ZipFile(z, "w"):
            pass
        r = self.run_cli("--backup", z, expected=1)
        self.assertIn("archive_empty", self.codes(r))

    def test_zip_file_directory_conflict(self):
        z = self.root / "backup.zip"
        with zipfile.ZipFile(z, "w") as archive:
            archive.writestr("a", "file")
            archive.writestr("a/b", "child")
        r = self.run_cli("--backup", z, expected=2)
        self.assertIn("archive_file_directory_conflict", self.codes(r))

    def test_gzip_empty_file(self):
        g = self.root / "database.gz"
        g.write_bytes(b"")
        r = self.run_cli("--backup", g, expected=2)
        self.assertIn("backup_unreadable_or_corrupt", self.codes(r))

    def test_valid_empty_gzip(self):
        g = self.root / "database.gz"
        g.write_bytes(gzip.compress(b""))
        r = self.run_cli("--backup", g, expected=1)
        self.assertIn("archive_empty", self.codes(r))

    def test_zip_case_collision(self):
        z = self.root / "backup.zip"
        with zipfile.ZipFile(z,"w") as archive:
            archive.writestr("A.txt", "one")
            archive.writestr("a.txt", "two")
        r = self.run_cli("--backup", z, expected=2)
        self.assertIn("archive_path_collision", self.codes(r))

    def test_zip_symlink(self):
        z = self.root / "backup.zip"
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(z,"w") as archive:
            archive.writestr(info, "target")
        r = self.run_cli("--backup", z, expected=2)
        self.assertIn("archive_special_entry", self.codes(r))

    def test_zip_expansion_limit(self):
        z = self.root / "backup.zip"
        with zipfile.ZipFile(z,"w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("a.txt", b'x' * (w.MIB+1))
        r = self.run_cli("--backup", z, "--max-expanded-mib", "1", expected=2)
        self.assertIn("archive_expansion_limit", self.codes(r))

    def test_zip_corrupt_payload(self):
        z = self.root / "backup.zip"
        with zipfile.ZipFile(z,"w") as archive:
            archive.writestr("example.txt", b"UNIQUE_PAYLOAD")
        z.write_bytes(z.read_bytes().replace(b"UNIQUE_PAYLOAD", b"CORRUP_PAYLOAD"))
        r = self.run_cli("--backup", z, expected=2)
        self.assertIn("archive_entry_unreadable", self.codes(r))

    def test_gzip_truncated(self):
        g = self.root / "database.gz"
        g.write_bytes(gzip.compress(b"synthetic sql")[:-5])
        r = self.run_cli("--backup", g, expected=2)
        self.assertIn("backup_unreadable_or_corrupt", self.codes(r))

    def test_gzip_limit(self):
        g = self.root / "database.gz"
        g.write_bytes(gzip.compress(b'x' * (w.MIB+1)))
        r = self.run_cli("--backup", g, "--max-expanded-mib", "1", expected=2)
        self.assertIn("archive_expansion_limit", self.codes(r))

    def test_deterministic_and_no_contents(self):
        wxr(self.wxr, item(content="<p>PRIVATE TEST STRING</p>"))
        args = ("--wxr", self.wxr, "--uploads", self.uploads)
        r1 = self.run_cli(*args)
        r2 = self.run_cli(*args)
        self.assertEqual(r1, r2)
        self.assertNotIn("PRIVATE TEST STRING", json.dumps(r1))

    def test_portable_paths(self):
        for v in ("../a", "/a", "C:/file", "dir\\file", "aux.txt", "x//a", "x/.", "x/../a", "a."):
            with self.subTest(v=v):
                self.assertIsNone(w.safe_relative(v))
        self.assertEqual(w.safe_relative("2026/hello world.png").as_posix(), "2026/hello world.png")


if __name__ == "__main__":
    unittest.main()

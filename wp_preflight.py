"""Offline, read-only WordPress migration preflight. Python 3.10+."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import unicodedata
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET
import zipfile
import zlib

VERSION = "0.1.0"
MIB = 1024 * 1024
CHUNK = MIB
NAMESPACES = (
    "http://wordpress.org/export/1.2/",
    "http://wordpress.org/export/1.1/",
    "http://wordpress.org/export/1.0/",
)
CONTENT = "{http://purl.org/rss/1.0/modules/content/}encoded"
MAX_FINDINGS = 5000


class Report:
    def __init__(self):
        self.stats = {}
        self.findings = []
        self.counts = Counter()

    def add(self, level, code, **location):
        self.counts[level] += 1
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append({"level": level, "code": code, **location})

    def output(self):
        return {
            "schema": 1, "version": VERSION,
            "status": "error" if self.counts["error"] else
                      "warning" if self.counts["warning"] else "pass",
            "checks": self.stats, "counts": dict(sorted(self.counts.items())),
            "findings": self.findings,
            "omitted_findings": sum(self.counts.values()) - len(self.findings),
        }

    def exit_code(self):
        return 2 if self.counts["error"] else 1 if self.counts["warning"] else 0


def safe_relative(value):
    """Reject paths unsafe on POSIX or Windows; do not normalize away traversal."""
    if not value or len(value) > 4096 or "\\" in value or ":" in value:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    parts = value.rstrip("/").split("/")
    if any(p in ("", ".", "..") or p.endswith((" ", "."))
           or re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", p)
           for p in parts):
        return None
    if any(any(c in '<>"|?*' for c in p) for p in parts):
        return None
    return PurePosixPath(*parts)


def portable_key(value):
    return unicodedata.normalize("NFC", value).casefold()


def local_file(root, rel):
    """Do not follow symlinks in upload paths; root itself must be a directory."""
    if rel is None:
        return "unsafe", None
    cur = root
    for part in rel.parts:
        cur = cur / part
        try:
            if cur.is_symlink() or getattr(cur.lstat(), "st_file_attributes", 0) & 0x400:
                return "unsafe", None
        except FileNotFoundError:
            return "missing", None
        except OSError:
            return "unreadable", None
    try:
        if not cur.resolve().is_relative_to(root.resolve()):
            return "unsafe", None
        if not cur.is_file():
            return "missing", None
    except OSError:
        return "unreadable", None
    return "ok", cur


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.values = []

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key in ("href", "src", "poster") and value:
                self.values.append(value)

    handle_startendtag = handle_starttag


def media_ref(url, origin_hosts, upload_prefixes):
    """Resolve *only* same-site upload URLs; never make a network request."""
    try:
        u = urlsplit(url)
        if u.scheme and u.scheme.lower() not in ("http", "https"):
            return None
        if u.netloc and (u.hostname or "").lower() not in origin_hosts:
            return None
        if not u.netloc and (u.scheme or not u.path.startswith("/")):
            return None
        path = unquote(u.path)
        for prefix in upload_prefixes:
            if path.startswith(prefix):
                return path[len(prefix):]
    except (ValueError, UnicodeError):
        return None
    return None


def load_wxr(path, max_xml):
    # WXR exported by WordPress is normally UTF-8. Reject alternative encodings
    # rather than attempting to inspect a potentially dangerous encoded DTD.
    with path.open("rb") as f:
        raw = f.read(max_xml + 1)
    if len(raw) > max_xml:
        raise ValueError("wxr_size_limit")
    decoded = raw.decode("utf-8-sig")
    decl = re.match(r'^\s*<\?xml\s+([^?]*)\?>', decoded, re.I)
    if decl:
        enc = re.search(r'encoding\s*=\s*["\']([^"\']+)["\']', decl.group(1), re.I)
        if enc and enc.group(1).lower() not in ("utf-8", "utf8"):
            raise ValueError("wxr_encoding_unsupported")
    # Conservative: DTD/entity declarations even inside comments are rejected.
    if "\x00" in decoded or re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", decoded, re.I):
        raise ValueError("wxr_unsafe_xml")
    return ET.fromstring(decoded)


def audit_wxr(path, uploads, report, max_xml, hash_media, max_bytes):
    try:
        root = load_wxr(path, max_xml)
    except (OSError, ET.ParseError, UnicodeError, ValueError) as exc:
        known = ("wxr_size_limit", "wxr_encoding_unsupported", "wxr_unsafe_xml")
        report.add("error", str(exc) if str(exc) in known else "wxr_unreadable_or_invalid")
        return
    channel = root.find("channel") if root.tag == "rss" else None
    if channel is None:
        report.add("error", "wxr_not_rss")
        return
    ns = next((f"{{{n}}}" for n in NAMESPACES
               if channel.find(f"{{{n}}}wxr_version") is not None), None)
    if ns is None:
        report.add("error", "wxr_version_missing_or_unsupported")
        return
    items = channel.findall("item")
    stat_out = {"items": len(items), "types": {}, "attachment_paths": 0,
                "local_media_checked": 0, "local_media_present": 0,
                "local_media_missing": 0, "content_refs_checked": 0,
                "hashed_files": 0}
    report.stats["wxr"] = stat_out
    types = Counter()
    ids = set()
    parents = []
    attachments = []
    refs = []
    seen_paths = defaultdict(list)
    origins = set()
    prefixes = {"/wp-content/uploads/"}
    for name in (ns + "base_site_url", ns + "base_blog_url", "link"):
        try:
            base = urlsplit(channel.findtext(name, ""))
            if base.hostname:
                origins.add(base.hostname.lower())
            if base.path.rstrip("/"):
                prefixes.add(base.path.rstrip("/") + "/wp-content/uploads/")
        except ValueError:
            pass
    if uploads is None:
        report.add("warning", "uploads_not_supplied_media_unverified")
    for idx, item in enumerate(items, 1):
        kind = item.findtext(ns + "post_type", "").strip()
        types[kind if re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", kind) else "(invalid-or-missing)"] += 1
        raw_id = item.findtext(ns + "post_id", "").strip()
        pid = None
        if re.fullmatch(r"[1-9][0-9]{0,18}", raw_id):
            pid = int(raw_id)
            if pid in ids:
                report.add("error", "duplicate_post_id", item=idx)
            ids.add(pid)
        else:
            report.add("warning", "invalid_or_missing_post_id", item=idx)
        parent = item.findtext(ns + "post_parent", "0").strip()
        if re.fullmatch(r"[1-9][0-9]{0,18}", parent):
            if pid == int(parent):
                report.add("error", "self_parent", item=idx)
            parents.append((idx, int(parent)))
        elif parent != "0":
            report.add("warning", "invalid_parent_id", item=idx)
        if kind == "attachment":
            values = [m.findtext(ns + "meta_value", "")
                      for m in item.findall(ns + "postmeta")
                      if m.findtext(ns + "meta_key") == "_wp_attached_file"]
            if len(set(values)) > 1:
                report.add("warning", "conflicting_attachment_paths", item=idx)
            val = values[0] if values else media_ref(
                item.findtext(ns + "attachment_url", ""), origins, prefixes)
            if val:
                attachments.append((idx, val))
                seen_paths[portable_key(val)].append(idx)
            else:
                report.add("warning", "attachment_path_unresolved", item=idx)
        content = item.findtext(CONTENT, "")
        if content:
            parser = Links()
            try:
                parser.feed(content)
                parser.close()
            except (ValueError, AssertionError):
                report.add("warning", "content_html_unparsed", item=idx)
            for url in parser.values:
                rel = media_ref(url, origins, prefixes)
                if rel is not None:
                    refs.append((idx, rel))
    stat_out["types"] = dict(sorted(types.items()))
    stat_out["attachment_paths"] = len(attachments)
    for idx, parent in parents:
        if parent not in ids:
            report.add("warning", "parent_not_in_export", item=idx)
    for indices in seen_paths.values():
        for idx in indices[1:]:
            report.add("warning", "shared_or_colliding_attachment_path", item=idx)
    hashes = {}
    checked = {}
    remaining = max_bytes
    for origin, records in (("attachment", attachments), ("content", refs)):
        for idx, val in records:
            rel = safe_relative(val)
            if rel is None:
                report.add("error", "unsafe_media_path", item=idx, origin=origin)
                continue
            if uploads is None:
                continue
            key = rel.as_posix()
            if key not in checked:
                checked[key] = local_file(uploads, rel)
                stat_out["local_media_checked"] += 1
                state = checked[key][0]
                if state == "ok":
                    stat_out["local_media_present"] += 1
                elif state == "missing":
                    stat_out["local_media_missing"] += 1
            if origin == "content":
                stat_out["content_refs_checked"] += 1
            state, file = checked[key]
            if state != "ok":
                report.add("warning" if state == "missing" else "error",
                           f"{origin}_media_{state}", item=idx)
            elif hash_media and origin == "attachment" and key not in hashes:
                hashes[key] = None
                try:
                    if remaining <= 0:
                        raise ValueError("hash_budget")
                    digest = hashlib.sha256()
                    with file.open("rb") as f:
                        while block := f.read(CHUNK):
                            remaining -= len(block)
                            if remaining < 0:
                                raise ValueError("hash_budget")
                            digest.update(block)
                    hashes[key] = digest.hexdigest()
                    stat_out["hashed_files"] += 1
                except (OSError, ValueError):
                    report.add("warning", "media_hash_incomplete", item=idx)
    by_hash = defaultdict(list)
    for key, digest in hashes.items():
        if digest is not None:
            by_hash[digest].append(key)
    stat_out["duplicate_content_groups"] = sum(len(v) > 1 for v in by_hash.values())
    if stat_out["duplicate_content_groups"]:
        report.add("warning", "duplicate_media_content",
                   groups=stat_out["duplicate_content_groups"])


def drain(file, allowance):
    total = 0
    while block := file.read(min(CHUNK, max(1, allowance - total + 1))):
        total += len(block)
        if total > allowance:
            raise ValueError("budget")
    return total


def audit_backup(path, number, report, budget):
    row = {"index": number, "format": "", "entries": 0, "verified_entries": 0,
           "expanded_bytes": 0, "complete": False}
    report.stats.setdefault("backups", []).append(row)
    pos = {"backup": number}
    try:
        suffix = path.suffix.lower()
        if suffix == ".zip":
            row["format"] = "zip"
            seen = set()
            files = set()
            implied_dirs = set()
            with zipfile.ZipFile(path) as archive:
                infos = archive.infolist()
                row["entries"] = len(infos)
                if not infos:
                    report.add("warning", "archive_empty", **pos)
                if len(infos) > 200000:
                    report.add("error", "archive_entry_limit", **pos)
                    return
                for index, info in enumerate(infos, 1):
                    rel = safe_relative(info.orig_filename)
                    if rel is None:
                        report.add("error", "archive_unsafe_path", entry=index, **pos)
                        continue
                    key = portable_key(rel.as_posix())
                    if key in seen:
                        report.add("error", "archive_path_collision", entry=index, **pos)
                        continue
                    seen.add(key)
                    parents = {portable_key(p.as_posix()) for p in rel.parents if p != PurePosixPath(".")}
                    if parents & files or (not info.is_dir() and key in implied_dirs):
                        report.add("error", "archive_file_directory_conflict", entry=index, **pos)
                        continue
                    implied_dirs.update(parents)
                    if not info.is_dir():
                        files.add(key)
                    mode = (info.external_attr >> 16) & 0xFFFF
                    if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                        report.add("error", "archive_special_entry", entry=index, **pos)
                        continue
                    if info.flag_bits & 1:
                        report.add("error", "archive_encrypted_entry", entry=index, **pos)
                        continue
                    if info.file_size > budget - row["expanded_bytes"]:
                        report.add("error", "archive_expansion_limit", entry=index, **pos)
                        return
                    try:
                        with archive.open(info) as f:
                            row["expanded_bytes"] += drain(f, budget - row["expanded_bytes"])
                        row["verified_entries"] += 1
                    except (OSError, RuntimeError, NotImplementedError, zipfile.BadZipFile, ValueError, zlib.error):
                        report.add("error", "archive_entry_unreadable", entry=index, **pos)
                        return
                row["complete"] = row["entries"] == row["verified_entries"]
        elif suffix == ".gz":
            row["format"] = "gzip"
            row["entries"] = 1
            with path.open("rb") as probe:
                if probe.read(2) != b"\x1f\x8b":
                    report.add("error", "backup_unreadable_or_corrupt", **pos)
                    return
            with gzip.open(path, "rb") as f:
                row["expanded_bytes"] = drain(f, budget)
            if row["expanded_bytes"] == 0:
                report.add("warning", "archive_empty", **pos)
            row["verified_entries"] = 1
            row["complete"] = True
        else:
            report.add("error", "backup_format_unsupported", **pos)
    except ValueError:
        report.add("error", "archive_expansion_limit", **pos)
    except (OSError, EOFError, zipfile.BadZipFile, zlib.error):
        report.add("error", "backup_unreadable_or_corrupt", **pos)


def positive_int(value):
    try:
        n = int(value)
        if not 1 <= n <= 1048576:
            raise ValueError
        return n
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected integer between 1 and 1048576") from exc


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    cli.add_argument("--wxr", type=Path, help="Local WordPress XML export")
    cli.add_argument("--uploads", type=Path, help="Extracted, local wp-content/uploads folder")
    cli.add_argument("--backup", type=Path, action="append", default=[], help="ZIP or GZ (repeatable)")
    cli.add_argument("--hash-media", action="store_true", help="Compare SHA256 of referenced attachments")
    cli.add_argument("--max-xml-mib", type=positive_int, default=64)
    cli.add_argument("--max-expanded-mib", type=positive_int, default=2048,
                     help="Per-archive limit and separate total media hash budget")
    args = cli.parse_args(argv)
    if not args.wxr and not args.backup:
        cli.error("provide --wxr or at least one --backup")
    if (args.uploads or args.hash_media) and not args.wxr:
        cli.error("--uploads and --hash-media require --wxr")
    if args.hash_media and not args.uploads:
        cli.error("--hash-media requires --uploads")
    report = Report()
    if args.uploads and (not args.uploads.is_dir() or args.uploads.is_symlink()
                         or getattr(args.uploads.lstat(), "st_file_attributes", 0) & 0x400):
        report.add("error", "uploads_not_plain_directory")
    elif args.wxr:
        audit_wxr(args.wxr, args.uploads, report, args.max_xml_mib * MIB,
                  args.hash_media, args.max_expanded_mib * MIB)
    for i, path in enumerate(args.backup, 1):
        audit_backup(path, i, report, args.max_expanded_mib * MIB)
    print(json.dumps(report.output(), indent=2, ensure_ascii=True, sort_keys=True))
    return report.exit_code()


if __name__ == "__main__":
    sys.exit(main())

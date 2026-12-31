# WP Migration Preflight

**Catch missing media and damaged backup archives before moving a WordPress site.**

An independent, AI-assisted, offline, read-only Python command-line utility for site owners and migration engineers. It examines an exported WXR XML file, a local uploads directory and optional backup archives, then emits a deterministic JSON report. It doesn't connect to WordPress, import a database, extract archives or upload anything.

[Русское руководство](README.ru.md)

## Why it exists

A ZIP that opens and a migration that reports success are not proof that attachments survived. WP Migration Preflight checks several inexpensive signals *before* restoration, with reproducible findings referenced by one-based WXR item or archive entry number. It is an initial diagnostic, not a replacement for a real isolated restore.

## Quick start

Requirements: Python 3.10+; no third-party runtime dependencies. Use local, trusted copies of data. No installation needed.

```bash
python wp_preflight.py --help
python examples/generate_demo.py demo
python wp_preflight.py --wxr demo/export.xml --uploads demo/uploads --backup demo/uploads.zip --backup demo/database.sql.gz --hash-media
```

On Windows use `py -3` if `python` is unavailable. The demo creates a new directory and refuses to overwrite an existing one. The example database is fictional text, **not** a restorable DB.

## Checks in v0.1.0

| Area | Check |
| --- | --- |
| WXR | Parses UTF-8 WordPress export namespaces 1.0–1.2, counts items and types, flags duplicate/invalid IDs, missing parents and self-parenting |
| Local media | Attachment metadata or same-site upload URL fallback; local file presence, unsafe names, symlinks/reparse points, shared/colliding paths |
| Content | HTML `href`, `src`, `poster` references under standard same-site upload paths; no external fetching |
| Duplicates | Optional SHA-256 comparison of referenced attachment files |
| ZIP | Reads payloads and verifies CRC, flags unsafe paths, special/encrypted entries, portable path collisions and file/directory conflicts |
| GZIP | Reads decompressed data to EOF, validating the stream; flags truncated, invalid or oversized data |
| Resources | Default 64 MiB XML limit, 2 GiB expanded-data budget per archive and separate media hashing budget; 200,000 ZIP-entry cap |

### Audit your own copies

```bash
python wp_preflight.py --wxr export.xml --uploads /path/to/wp-content/uploads --backup files.zip --backup db.sql.gz --hash-media > preflight.json
```

Inputs are not modified; stdout is JSON. The CLI deliberately reports source item/entry numbers rather than content, usernames, URLs, filenames or file hashes. Do not share reports without checking them for sensitivity.

Exit codes: **0** no findings, **1** warning(s), **2** input/check error(s). No finding does not prove a site is safe to deploy. Without `--uploads`, the result explicitly warns that local media wasn't verified. ZIP/GZIP verification is per supplied file, not proof all needed backups exist. To adjust limits use `--max-xml-mib` and `--max-expanded-mib`; raising limits increases resource usage.

## What this does not do

- No live link checks, external URLs, upload or text transmission, WordPress access, SQL execution or archive extraction.
- No proof of complete imports, permissions, DB consistency, serialized metadata integrity or plugin compatibility.
- No CSS/JS scanning, `srcset` expansion, custom upload paths, full post-link graph, partial-export parent reconstruction, attachment thumbnails/metadata or cross-archive completeness.
- WXR scanning is in-memory and limited to UTF-8. ZIP central directories are read by Python before the entry cap can be enforced. Use trusted local input, do not treat it as a sandbox for malicious files, and do not change the input directory during a scan.
- No guarantee of archive safety for subsequent extraction. Treat archive-integrity results as a first pass; a real restore remains necessary.

## Development

```bash
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [ROADMAP.md](ROADMAP.md). All fixtures are fictional. Please never include real database exports, production credentials or personal data in issues or pull requests.

This project is independent and not affiliated with or endorsed by WordPress or OpenAI.

License: MIT; see [LICENSE](LICENSE).

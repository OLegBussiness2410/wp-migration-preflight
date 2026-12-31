# Local validation — 0.1.0 release candidate

- Python 3.12.16 on Linux: 35/35 local unittest cases passed through the CLI entry point or direct path validation.
- Synthetic example: 2 WXR items, 1 attachment file checked/present, 1 matching content reference, 1 hashed file, 1 ZIP and 1 GZIP verified, zero findings, exit 0.
- Test coverage includes missing media, unsafe paths (including encoded traversal), duplicate IDs/media paths/content, dangling and self-parented records, symlink rejection, XML DTD and size limits, ZIP CRC failure, special ZIP entry rejection, case collision and file/directory conflict, GZIP truncation and expansion limits, report determinism.
- Python 3.12.16 on Windows: 34 passed, 1 skipped (symlink creation unavailable), and fictional demo passed. No elevation for symlink creation was attempted.
- No production backup, private website, GitHub workflow, macOS execution, restore, or external network access tested. This is a local release candidate, not an assurance of full migration completeness.

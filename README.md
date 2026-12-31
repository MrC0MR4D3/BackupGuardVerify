# BackupGuard Verify

Read-only SHA-256 verification for a restored folder. Create a manifest of a known-good, stable source tree, store it separately in a trusted location, then compare a restored copy against it. Missing files, unexpected additions, different content (even at the same size), changed entry types, and missing or extra empty directory names are reported.

This helps IT operators perform file-level restoration checks. [CISA's StopRansomware guidance](https://www.cisa.gov/sites/default/files/2025-03/StopRansomware-Guide%20508.pdf) recommends testing backup integrity and availability; [CIS Control 11.5](https://cas.docs.cisecurity.org/en/latest/source/Controls11/) addresses recovery testing.

## Quick start

Python 3.11+; zero runtime dependencies. Clone/download the repository. Run the self-contained fictional demo from its root (creates and cleans up temporary files only):

```sh
python examples/demo.py
```

It shows a deliberately modified report. The underlying verification returns 1 for the mismatch; the demo returns 0 when the intended mismatch is detected.

For an actual authorized comparison, use two explicitly selected directories and a manifest stored **outside both** (replace these illustrative paths):

```sh
python -m backupguard_verify capture /path/to/known-good > /separate/location/manifest.json
python -m backupguard_verify verify /separate/location/manifest.json /path/to/restored
python -m backupguard_verify verify /separate/location/manifest.json /path/to/restored --summary-only
```

On Windows PowerShell 5.1, write the UTF-8-compatible manifest using `| Out-File -Encoding ascii example-manifest.json` to a separate location rather than `>` (which defaults to UTF-16). The JSON is ASCII-escaped, so this is lossless. Use UTF-8/ASCII manifest encoding.

To install locally: `python -m pip install .`, then use `backupguard-verify capture ...` and `backupguard-verify verify ...`.

For real restoration tests:
1. Capture a known-good source or consistent filesystem snapshot **before** copying/restoring. Save the manifest outside both compared trees.
2. Store the manifest securely, separately from the backup; ensure its authenticity through your trusted storage process.
3. Restore using your normal backup system into a separate non-production location.
4. Run verify against that stable restored copy. Investigate any mismatch instead of overwriting production files.

## Exit codes

- 0: manifest captured, or every compared relative path, file byte hash and entry type matches.
- 1: missing, extra, changed entries.
- 2: input invalid/incomplete, unreadable file, unsupported entry, detected change during capture, or other comparison failure.

## Scope and privacy

- It does not create a backup, decrypt archives, restore/repair files, execute restored code, detect malware, or write into either tree. The CLI reads the explicit directories/manifest and emits JSON to stdout; use redirection only to a separate location. Matches show byte-level restoration relative to the chosen baseline, not application consistency, filesystem permissions, alternate data streams, sparse layout, timestamps, ownership, ACLs, media health, or full disaster recovery readiness.
- A SHA-256 manifest is **not** an authenticated signature. If both files and manifest are tampered with, a match proves nothing. Keep a known-good, protected manifest.
- Use stable trusted local directories you own or are authorized to review. There is no atomic filesystem snapshot. Do not run on live changing data or an adversarial tree. The tool rejects symlinks/reparse points and non-regular/non-directory entries. It checks entry identity/stat state while reading but cannot protect against all concurrent races, filesystem mounts, network filesystems, or changing ancestors. Cross-platform comparison uses exact case-sensitive relative names with slash separators; paths with backslashes, colons, control characters or unsupported encodings fail instead of being silently skipped. Input limited to 20,000 tree entries, 128 levels and 16 MiB manifests; file bytes streamed in 1 MiB chunks.
- Manifest contains relative filenames, sizes and hashes, which may be sensitive. Detailed verification output contains relative paths but no hashes. `--summary-only` emits counts and match status without paths; counts may still be sensitive. No network requests, telemetry, auto-discovery, or upload. Use fictional data for public bug reports.

## Development

```sh
python -m unittest discover -s tests -v
```

AI-assisted early-stage open-source project, MIT licensed. Not an audited recovery product, not a substitute for full recovery drills.

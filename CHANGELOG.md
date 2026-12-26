# Changelog

## 0.1.2 — Desktop preview

- Add a desktop vault, history and recovery interface.
- Build a per-user Windows installer and test installation, recovery and uninstall in CI.

## 0.1.1 — Windows preview

- Run the CLI directly in Windows PowerShell using Python 3.13.
- Skip reparse points and case-insensitive secret paths. Refuse alternate data stream exports.
- Exercise Windows and Linux in GitHub Actions.

## 0.1.0 — initial hardened release

- Encrypted vault, keyed deduplication and authenticated version metadata.
- Passphrase derivation, private permissions and symlink-safe file opening.
- Scan transactions and exclusive recovery output.
- 25 automated tests and a live terminal recovery test.
- Repository documentation and CI configuration.

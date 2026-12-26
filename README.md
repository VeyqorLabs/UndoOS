# UndoOS

**Encrypted local file recovery by VEYQOR.**

[![Version](https://img.shields.io/badge/version-0.1.0-blue)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

UndoOS records versions of regular files inside a selected workspace and exports earlier versions without replacing existing files. It runs locally and has no runtime network or telemetry functionality.

> Early release. Try disposable files first and keep independent backups.

## Features

- Scan once or monitor a selected directory every two seconds.
- Encrypted file contents, filenames and version timestamps using AES-256-GCM.
- Scrypt passphrase derivation and keyed SHA-256 content deduplication.
- Version history, deletion detection and recovery to a new file.
- Private vault permissions, exclusive output creation and authenticated decryption.
- No required accounts, cloud services or elevated privileges during operation.

## Quick start

Requires Python 3.12 (tested on Linux). POSIX filesystem support is required. macOS is unverified and native Windows is unsupported in this release.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
mkdir demo
printf 'first version\n' > demo/sample.txt
python undoos.py demo watch
```

Enter a strong unique passphrase of at least 12 characters. Wait for the first successful scan. In a separate terminal, edit or delete the test file. Stop monitoring with Ctrl+C.

```sh
python undoos.py demo history
python undoos.py demo recover --version 1 --output restored.txt
```

Use the saved version ID shown by history. The output must be a new path. The vault is stored under ~/.undoos-v01. Back it up separately and remember the passphrase. Lost passphrases cannot be recovered. Avoid entering passwords through scripts or redirected terminals.

## Tests

```sh
python -m unittest discover -s tests -v
python -m pip check
```

See [test results](TEST-RESULTS.txt) and [security](SECURITY.md).

## Limitations

Polling can miss intermediate changes and is not a filesystem snapshot. Files over 20 MiB, symlinks, hard-linked files, other-device entries and certain secret/dependency paths are skipped. Secret exclusions are incomplete. Store growth is unbounded. File permissions, directory structure, applications and operating-system settings are not restored. A failed output write may leave a partial new file. This version is incompatible with the original unencrypted vault. Do not delete old backups. No GUI, REST API, native Rust engine or full system rollback in this release.

See [privacy](PRIVACY.md), [contributing](CONTRIBUTING.md) and [licence](LICENSE).

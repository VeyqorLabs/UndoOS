# UndoOS

**Encrypted local file recovery for Windows by VEYQOR.**

[![Version](https://img.shields.io/badge/version-0.1.2-blue)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

UndoOS records versions of regular files inside a selected workspace and exports earlier versions without replacing existing files. It runs locally and has no runtime network or telemetry functionality.

> Early release. Try disposable files first and keep independent backups.

## Features

- Scan once or monitor a selected directory every two seconds.
- Encrypted file contents, filenames and version timestamps using AES-256-GCM.
- Scrypt passphrase derivation and keyed SHA-256 content deduplication.
- Version history, deletion detection and recovery to a new file.
- Platform-specific vault permissions, exclusive output creation and authenticated decryption.
- No required accounts, cloud services or elevated privileges during operation.

## Windows desktop preview

Run `python desktop.py` with the dependencies installed. Choose a local folder, open a vault, then start watching. Select a saved version and recover it under a new name. Lock the vault before leaving. Large scans can temporarily freeze the window.

The Windows installer workflow builds an unsigned per-user setup executable. Download the UndoOS-Windows-Setup artifact from a successful Windows installer run on main and extract it. Uninstalling leaves encrypted history in your user profile. Do not bypass OS security warnings.

## Windows quick start

Use Python 3.13 on Windows with a local NTFS folder. Open PowerShell in the extracted project folder. No WSL or administrator access is required.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
New-Item -ItemType Directory -Path .\demo -ErrorAction Stop
New-Item -ItemType File -Path .\demo\sample.txt -Value 'first version'
.\.venv\Scripts\python.exe .\undoos.py .\demo watch
```

Use a fresh demo folder. Enter a unique passphrase of at least 12 characters. Wait for a saved count of 1. Edit the file, wait for the next save and press Ctrl+C. Reuse the same passphrase for history and recovery.

```powershell
.\.venv\Scripts\python.exe .\undoos.py .\demo history
.\.venv\Scripts\python.exe .\undoos.py .\demo recover --version 1 --output .\restored.txt
Get-Content .\restored.txt
```

Choose the actual version ID from history. Recover into a trusted private directory. Output files inherit Windows permissions from their destination. Keep the vault under your private profile at `%USERPROFILE%\.undoos-v01`. Use local files outside cloud sync folders. Junctions and other reparse points are excluded. Existing Windows directory permissions are not audited.

## Linux quick start

Use Python 3.12 or 3.13. macOS is unverified.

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

Polling can miss intermediate changes and is not a filesystem snapshot. Files over 20 MiB, symlinks, hard-linked files, other-device entries and certain secret/dependency paths are skipped. Secret exclusions are incomplete. Store growth is unbounded. File permissions, directory structure, applications and operating-system settings are not restored. A failed output write may leave a partial new file. This version is incompatible with the original unencrypted vault. Do not delete old backups. No REST API, native Rust engine or full system rollback in this release.

See [privacy](PRIVACY.md), [contributing](CONTRIBUTING.md) and [licence](LICENSE).

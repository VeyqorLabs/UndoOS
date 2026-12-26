# UndoOS v0.1.2 · Preview

UndoOS saves encrypted versions of files in a folder you choose. After an accidental edit or deletion, select an earlier version and export it to a fresh path.

## Try it

Follow the [quick start](README.md#quick-start) on Windows with Python 3.13 with a disposable folder. Run the watcher before changing files. Keep the same workspace path and passphrase to access history.

## Before upgrading

This preview uses a separate encrypted vault. Older plaintext history stays on disk and is not migrated or erased. Keep your original backups and application until you have verified recovery.

## Test coverage

The [earlier Linux test log](TEST-RESULTS.txt) covers file recovery, password rejection, altered data and permission checks. See the [security limitations](SECURITY.md) before use. This is an experimental desktop and CLI preview with a 20 MiB per-file limit.

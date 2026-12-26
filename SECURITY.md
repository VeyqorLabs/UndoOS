# Security

## Supported version

0.1.1 is an experimental release. Keep dependencies up to date and maintain an independent backup.

## Report privately

Use GitHub's private vulnerability reporting if enabled. Do not include passwords, vault files, real filenames, private logs or third-party personal data in public issues. Provide a minimal synthetic reproduction and affected version. If private reporting is unavailable, do not post sensitive details publicly.

## Threat model

The application protects captured contents and encrypted version metadata at rest, assuming a trustworthy operating system, Python environment, strong passphrase and a private vault directory. It uses AES-256-GCM with randomly generated nonces, scrypt and separated HMAC keys. It checks authentication before returning plaintext. It does not overwrite an existing recovery destination.

Encryption does not protect against malware or processes running as the same user, privileged attackers, compromised dependencies, unlocked memory, terminal output, swap, malicious storage devices, filesystem races in hostile workspaces, deletion of the vault, or replay of an older database. File sizes, counts, equality patterns and an unkeyed hash of the workspace path remain observable. Recovered copies are plaintext. Linux requests mode 0600. Windows exports inherit the parent directory ACL. Use private local NTFS directories. Python 3.13 restricts newly created vault directories to the user and administrators. Existing Windows ACLs are not validated. The application does not guarantee secure erasure or complete capture.

Keep the vault and recovery destination in trusted directories. Do not monitor a shared or adversarial workspace. Keep independent offline backups and use full-disk encryption if appropriate.

## Verification scope

For v0.1.0, 25 automated tests and a live terminal scenario were executed on Linux with Python 3.12.16 and cryptography 50.0.0. No independent security audit, comprehensive dependency vulnerability scan or cross-platform validation has been completed. Security issues may remain.

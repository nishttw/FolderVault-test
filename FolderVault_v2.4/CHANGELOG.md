# FolderVault v2.4 — Changelog

## v2.4.0 (Cryptographically Authenticated Post-Commit Recovery & Corrupted Journal Quarantine)
Fixes both critical startup-recovery vulnerabilities identified in v2.3:

1. **Issue #1 — Full Cryptographic Verification Required Before Deleting Staged Plaintext (`VaultManager.cs`, `MainWindow.xaml.cs`, `ProtectionTransaction.cs`):**
   - Removed `TryRecoverMetadataAndManifestPresence()` completely. `RunStartupRecovery()` **never** deletes `StagedDeletePath` automatically based on file presence or size.
   - Interrupted `SettingsCommitted` transactions now surface a `PendingRecoveryItem` (`PendingPostCommitVerification`) and preserve `StagedDeletePath` untouched until the user supplies their password to `CompletePendingPostCommitRecoveryAsync()`.
   - `VerifyCommittedVaultCryptographically()` authenticates `vault.meta` (unwrap `MasterKey` with AAD), authenticates `manifest.enc` via AES-256-GCM, opens every referenced `.fvb` blob, checks its 64-byte `FVB2` HMAC-SHA256 header and exact `expectedManifestLength`, and decrypts/authenticates every 64 KiB AES-256-GCM chunk before `StagedDeletePath` may be deleted.
   - If verification fails for any reason, `StagedDeletePath` is preserved and `RestoreStagedFolderFromRecovery()` allows restoring the original folder safely.
2. **Issue #2 — Corrupted Transaction Journal Quarantine & Artifact Scanning (`VaultManager.cs`, `MainWindow.xaml.cs`):**
   - `RunStartupRecovery()` **never** silently deletes malformed or truncated `.ptxn.json` files.
   - `HandleCorruptedTransactionJournal()` moves any unreadable/truncated journal to `%LOCALAPPDATA%\FolderVault\RecoveryQuarantine\`, scans for matching `.fv_pending_delete_<vaultId>` directories, reports existence of all four artifacts (original folder, staged folder, launcher, vault store), never auto-deletes ambiguous staged directories, and offers safe restoration via `RestoreStagedFolderFromRecovery()`.
3. **8 New Executable C# xUnit Regression Tests (`VaultIntegrationTests.cs`):**
   - Covers corrupted manifest, tampered encrypted blob, invalid `vault.meta`, missing manifest + backup, valid authenticated post-commit cleanup, truncated `.ptxn.json` quarantine, malformed JSON quarantine + staged restore, and zero auto-deletion on startup without cryptographic verification.

## v2.3.0
- Transaction-level multi-chunk `FVTX` WAL covering entire `Write()` / `SetLength()` atomically, plus durable 6-phase `.ptxn.json` protection transaction journal and orphan vault recovery.

## v2.2.0
- Immediate old-password revocation in `vault.meta.bak`, double-power-failure-safe startup WAL recovery (`keepWalOnRecovery: true`), transactional rename-and-commit, non-silent WinFsp test assertion, and unified `build.bat`.

## v2.1.0 & v2.0.0
- Full `FVB2` authenticated headers, per-blob WAL, AAD-bound `vault.meta`, `DeleteOnFinalRelease`, `..` traversal guards, `SecureString` + `VirtualLock` + WER suppression, open-handle safe-lock, `NOT_CONTENT_INDEXED`, `CurrentUserOnly` IPC, and `UserChoice` detection.

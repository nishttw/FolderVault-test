# FolderVault — Changelog

## v2.6.0
Phase 2A quality, performance, and engineering updates (`2A-1`–`2A-7`):

1. **2A-1 — Fix Duplicate Startup Recovery Entry (`VaultManager.cs`):**
   - Skips vaults already owned by an active `.ptxn.json` transaction in Loop 3 of `RunStartupRecovery()` so interrupted `SettingsCommitted` vaults with damaged `vault.meta` produce a single `PendingPostCommitVerification` item rather than a duplicate `FailedStartupRecovery` entry.
2. **2A-2 — Fast Group-Committed Small-File Writes (`VaultGroupJournal.cs`, `ChunkedFileStore.cs`, `EncryptedVaultFileSystem.cs`, `VaultManager.cs`):**
   - Replaces per-file `FlushFileBuffers` and full `manifest.enc` rewrites on closed small files (`<= 256 KiB`) with an AES-256-GCM authenticated batch write-ahead journal (`gcwal\batch_*.wal`) flushed on a 350 ms group-commit timer (or every 512 files / 4 MiB) before `manifest.enc` commits, with full journal replay on mount and unprotect and clean checkpointing on lock/unmount.
   - Defers unclosed brand-new blob flushes and avoids publishing half-written open files into `manifest.enc` until closed or flushed, preserving sub-second crash durability (`< 1 s`) alongside high small-file and large-file throughput.
3. **2A-3 — Visible `.fvault` Extension (`ShellIntegration.cs`):**
   - Stops setting `NeverShowExt` on `FolderVault.ProtectedFolder` and actively deletes legacy `NeverShowExt` registry values from `.fvault` and its ProgId on startup.
4. **2A-4 — Safe Exception Logging & Plain Error Dialogs (`SafeExceptionLogger.cs`, `App.xaml.cs`, `InactivityMonitor.cs`, `SingleInstanceIpc.cs`, `EncryptedVaultFileSystem.cs`):**
   - Wires global unhandled exception handlers (`DispatcherUnhandledException`, `AppDomain.UnhandledException`, `TaskScheduler.UnobservedTaskException`) and logs background errors under `%LOCALAPPDATA%\FolderVault\logs` with secret-field scrubbing (no passwords, keys, or file contents) and a concise user error message.
5. **2A-5 — Remove Unreferenced `SetStartWithWindows` (`ShellIntegration.cs`):**
   - Removes the unused `SetStartWithWindows` method and `RunKeyPath`/`RunValueName` constants to eliminate dead HKCU startup-persistence code.
6. **2A-6 — Zero Build Warnings (`EncryptedVaultFileSystem.cs`):**
   - Removes duplicate `FILE_DIRECTORY_FILE`, `FILE_NON_DIRECTORY_FILE`, and `FILE_DELETE_ON_CLOSE` constants after verifying identical `uint` values on `Fsp.FileSystemBase`, eliminating all `CS0108` warnings.
7. **2A-7 — Node 24 CI Actions & Phase 2A Quick Run (`.github/workflows/test.yml`):**
   - Upgrades `actions/checkout` (`v7`), `actions/setup-dotnet` (`v6`), and `actions/upload-artifact` (`v7`) to Node 24 releases and includes Phase 2A tests and measurements in the quick workflow run summary.

## v2.5.0
Bug-fix and performance release addressing issues P1–P8:

1. **P1 — Junctions and Symlinks Safety (`VaultManager.cs`, `BestEffortDelete.cs`):**
   - Walks source folders without following junctions or symbolic links (`FileAttributes.ReparsePoint`). If any reparse point is found, protection is refused and the paths are listed in the error.
   - `BestEffortDelete` never recurses into or overwrites through reparse points (deletes only the link itself) and verifies every path stays inside the staged folder.
2. **P2 — Faster Writes & Safe Index Reconciliation (`ChunkedFileStore.cs`, `EncryptedVaultFileSystem.cs`, `VaultManager.cs`, `VaultMountManager.cs`):**
   - Keeps one WAL flush before touching `.fvb`, then writes all chunks and flushes once after updating the `FVB2` header instead of flushing every chunk.
   - Debounces `manifest.enc` saves (~2 s) during writes/creates instead of rewriting and backing up the full index on every extending write, while still saving on `Flush`, `Cleanup`, `Close`, and unmount.
   - Uses larger 4 MiB read batches when initially encrypting files in `ProtectFolderAsync`.
   - On mount and file open, when a blob's HMAC-authenticated `FVB2` header length differs from the index size, trusts the authenticated header, updates the index, and logs the reconciliation rather than failing with a rollback error.
3. **P3 — Large File Support Over 2 GB (`ChunkedFileStore.cs`):**
   - Splits `Write` and `SetLength` operations into ordered WAL transactions of at most 256 chunks (16 MiB) each, streaming WAL HMAC computation and using `long` size arithmetic throughout to eliminate 32-bit `int` overflow and multi-GB memory spikes.
4. **P4 — Explicit Confirmation Before Loading Backup Index (`VaultCrypto.cs`, `VaultManager.cs`, `MainWindow.xaml.cs`):**
   - Never falls back silently from a damaged `manifest.enc` to `manifest.enc.bak`. Throws `ManifestRecoveryRequiredException` instead.
   - In the UI, prompts the user to choose between opening the older backup (warning that files changed after its timestamp may be missing) or cancelling, and preserves the damaged index as `manifest.enc.damaged-<timestamp>`.
5. **P5 — Corrupted `settings.json` Recovery, Conflict Warnings & Archives UI (`VaultManager.cs`, `VaultViewModel.cs`, `MainWindow.xaml`, `MainWindow.xaml.cs`):**
   - Renames unreadable/corrupted `settings.json` to `settings.corrupt-<timestamp>.json` and rebuilds the registered vault list from valid `Vaults\<id>\` stores.
   - Stops quarantining valid vaults when an unrelated folder exists at the original path; registers them anyway and displays a warning to rename the conflicting folder before unlocking.
   - Adds an **Archives** section in the main window listing `%LOCALAPPDATA%\FolderVault\Archives\*` with a **Restore to list** button for stores with a valid `vault.meta`.
6. **P6 — Resilient Startup Recovery (`VaultManager.cs`, `ProtectionTransaction.cs`, `MainWindow.xaml.cs`):**
   - Wraps recovery of each transaction and each vault in `try/catch`. Failures preserve the transaction journal and files untouched, record a `PendingRecoveryItem` with error details and involved paths, and allow the app to finish starting.
7. **P7 — Immediate Handle Release Tracking (`EncryptedVaultFileSystem.cs`):**
   - Tracks `CleanedUp` state on open file contexts in `Cleanup` (with `PostCleanupWhenModifiedOnly = false` so read-only handles report `Cleanup` immediately) and counts only non-cleaned-up file contexts in `ActiveOpenFileHandleCount`, while keeping blob disposal in `Close`.
8. **P8 — Read-Only File Protection & Attribute Restoration (`VaultManager.cs`):**
   - Prechecks source files using `FileAccess.Read` and `FileShare.Read` (still rejecting files held open for writing by other apps), catches `UnauthorizedAccessException` alongside `IOException` with clear file-named errors, and restores file timestamps and attributes (including `ReadOnly`) when removing protection.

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

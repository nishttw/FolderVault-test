# FolderVault v2.4 — Installation, Authenticated Recovery & Testing Guide

FolderVault v2.4 is a hardened Windows 11 desktop application (C# / .NET 8 WPF + [WinFsp](https://winfsp.dev/rel/)) providing AES-256-GCM + Argon2id encryption for individual folders without virtual drive letters.

## 1. Prerequisites, Build & Full Test Execution
1. Install **.NET 8 SDK (Windows x64)** from [Microsoft .NET 8](https://dotnet.microsoft.com/en-us/download/dotnet/8.0).
2. Install **WinFsp** (one-time Administrator UAC) from [WinFsp Releases](https://winfsp.dev/rel/).
3. Install **Python 3**.
4. Extract `FolderVault-v2.4-Windows11.zip` to a local NTFS folder and double-click **`build.bat`** as a normal user (**not** Administrator). It runs `tests\verify_v2_4_spec.py` followed by the full C# xUnit suite (`dotnet test`), including all 8 v2.4 recovery regression tests, multi-chunk `FVTX` power-loss tests, and the live WinFsp standard-user mount/dismount test before publishing `dist\FolderVault.exe`.

## 2. Cryptographically Verified Recovery Policy (v2.4)
- **Zero unverified deletion:** Startup recovery never deletes a staged plaintext folder (`*.fv_pending_delete_*`) based on file existence or size. If protection was interrupted after `SettingsCommitted`, FolderVault prompts for your password, authenticates `vault.meta`, decrypts/authenticates `manifest.enc` (AES-256-GCM), and verifies every referenced `.fvb` blob's 64-byte `FVB2` HMAC header, logical length, and every 64 KiB AES-256-GCM chunk before deleting the staged copy. If any check fails, the staged folder is preserved and can be restored back to its original path in one click.
- **Corrupted transaction journal preservation:** Any truncated or malformed `.ptxn.json` is moved to `%LOCALAPPDATA%\FolderVault\RecoveryQuarantine\` (never silently deleted), matching `.fv_pending_delete_*` folders are scanned and surfaced, and ambiguous staged folders are never auto-deleted.

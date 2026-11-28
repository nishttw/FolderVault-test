# FolderVault v2.4 — Known Limitations & Honest Security Boundaries

1. **Windows Plaintext Leakage Outside the Vault (While Unlocked):**
   - `VirtualLock`, WER crash-dump suppression, `SecureString` handling, and `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` are **defense-in-depth measures only**—they do **not** prevent all Windows plaintext leakage (hibernation `hiberfil.sys`, `pagefile.sys`, Explorer `thumbcache_*.db`, `%APPDATA%\Microsoft\Windows\Recent\`, Windows Defender scanning, or third-party app `%TEMP%` / AutoRecover files).
   - Keep **Windows BitLocker / Device Encryption** enabled for full-disk defense-in-depth.

2. **No Secure Deletion Guarantee on SSDs:**
   - Overwriting files before deletion (`BestEffortDelete.cs`) is effective only on mechanical HDDs and does **not** guarantee physical erasure on NVMe/SATA SSDs due to FTL wear-leveling, over-provisioning, and TRIM.

3. **Password Required to Complete Interrupted Post-Commit Protection Recovery:**
   - Because FolderVault v2.4 refuses to delete a staged plaintext folder (`*.fv_pending_delete_*`) without full cryptographic verification of `vault.meta`, `manifest.enc`, and every encrypted `.fvb` chunk, an interrupted `SettingsCommitted` protection leaves the staged folder intact until you launch FolderVault and enter your password (or choose to roll back).

4. **Corrupted Transaction Journal Scope of Staged-Folder Scan:**
   - If a `.ptxn.json` journal is corrupted AND `Vaults\<vaultId>\vault.meta` is also unreadable, automatic scanning searches the user's Desktop, Documents, and configured search roots for `*.fv_pending_delete_<vaultId>`. If the protected folder lived in a custom directory outside those roots, the quarantined journal in `%LOCALAPPDATA%\FolderVault\RecoveryQuarantine\` is preserved for manual inspection and recovery.

5. **NTFS Local Drive, OneDrive & One-Time Admin WinFsp Install:**
   - WinFsp directory mounts require NTFS (not FAT32/exFAT), can conflict with OneDrive cloud-filter folders, require a one-time Administrator UAC install for WinFsp, and must run as a **standard non-elevated user** during everyday use.

6. **Junctions and Symbolic Links Not Supported:**
   - Protecting a folder that contains junctions or symbolic links (`FileAttributes.ReparsePoint`) is refused to prevent encrypting or deleting files outside the target folder.

7. **Debounced Index Persistence on Unclean Crash (While Unlocked):**
   - When writing inside an unlocked vault, `manifest.enc` saves are debounced (~2 seconds) and flushed on `Flush`, `Cleanup`, `Close`, and unmount. If power is lost while a file size update is pending, remounting reconciles the size from the blob's HMAC-authenticated `FVB2` header; however, a brand-new file that was never closed, flushed, or debounced before the crash may not yet be recorded in `manifest.enc`.

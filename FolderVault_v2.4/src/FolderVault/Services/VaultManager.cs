using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;
using FolderVault.Crypto;
using FolderVault.FileSystem;
using FolderVault.Models;

namespace FolderVault.Services;

public enum LockAttemptResult
{
    Locked,
    BlockedByOpenHandles,
    NotFound
}

/// <summary>
/// Hardened v2.4 VaultManager:
/// - Issue #1 Fix: NEVER deletes a staged plaintext directory during startup recovery based on file
///   presence or size alone. Post-commit cleanup requires explicit user password entry and FULL
///   cryptographic verification (vault.meta unwrap, AES-256-GCM manifest.enc authentication, every
///   referenced FVB2 blob's 64-byte HMAC header, expected logical length, and every 64 KiB AES-256-GCM
///   chunk) via CompletePendingPostCommitRecoveryAsync().
/// - Issue #2 Fix: NEVER silently deletes malformed or truncated .ptxn.json transaction journals.
///   Preserves them in RecoveryQuarantine\, scans for matching .fv_pending_delete_* directories,
///   inspects all 4 artifacts (original path, staged path, launcher, vault store), surfaces a
///   PendingRecoveryItem, and never auto-deletes ambiguous staged directories.
/// </summary>
public sealed class VaultManager : IDisposable
{
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    private readonly string _appDataRoot;
    private readonly string _vaultsRoot;
    private readonly string _archivesRoot;
    private readonly string _transactionsRoot;
    private readonly string _recoveryQuarantineRoot;
    private readonly string _settingsPath;
    private readonly IReadOnlyList<string> _recoverySearchRoots;
    private readonly VaultMountManager _mountManager;
    private readonly InactivityMonitor? _inactivityMonitor;
    private bool _settingsCorruptedOnStartup;

    public AppSettings Settings { get; private set; }
    public ObservableCollection<VaultViewModel> Vaults { get; } = new();
    public ObservableCollection<PendingRecoveryItem> PendingRecoveries { get; } = new();
    public ObservableCollection<ArchivedVaultItem> ArchivedVaults { get; } = new();
    public ObservableCollection<string> StartupWarnings { get; } = new();

    public string RecoveryQuarantineRoot => _recoveryQuarantineRoot;

    public event Action<string>? StatusMessage;

    public VaultManager(
        string? customAppDataRoot = null,
        bool enableInactivityTimer = true,
        IEnumerable<string>? additionalRecoverySearchRoots = null)
    {
        _appDataRoot = customAppDataRoot ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "FolderVault");
        _vaultsRoot = Path.Combine(_appDataRoot, "Vaults");
        _archivesRoot = Path.Combine(_appDataRoot, "Archives");
        _transactionsRoot = Path.Combine(_appDataRoot, "Transactions");
        _recoveryQuarantineRoot = Path.Combine(_appDataRoot, "RecoveryQuarantine");
        _settingsPath = Path.Combine(_appDataRoot, "settings.json");
        SafeExceptionLogger.RegisterSensitiveRoot(_vaultsRoot);

        var searchRoots = new List<string>();
        if (additionalRecoverySearchRoots != null)
            searchRoots.AddRange(additionalRecoverySearchRoots.Where(Directory.Exists));
        else
        {
            string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (Directory.Exists(desktop)) searchRoots.Add(desktop);
            if (Directory.Exists(docs)) searchRoots.Add(docs);
        }
        _recoverySearchRoots = searchRoots;

        Directory.CreateDirectory(_vaultsRoot);
        Directory.CreateDirectory(_archivesRoot);
        Directory.CreateDirectory(_transactionsRoot);
        Directory.CreateDirectory(_recoveryQuarantineRoot);
        Settings = LoadSettings();
        _mountManager = new VaultMountManager();

        RunStartupRecovery();
        LoadRegisteredVaults();
        RefreshArchives();

        if (enableInactivityTimer)
        {
            _inactivityMonitor = new InactivityMonitor(
                () => Settings.AutoLockMinutes,
                CheckAutoLock);
        }
    }

    public string GetStubPath(string originalFolderPath)
        => originalFolderPath.TrimEnd('\\') + ShellIntegration.Extension;

    public string GetVaultStoreDir(string vaultId)
        => Path.Combine(_vaultsRoot, vaultId);

    public string GetTransactionPath(string vaultId)
        => Path.Combine(_transactionsRoot, vaultId + ".ptxn.json");

    public static bool IsInsideOneDrive(string folderPath)
    {
        string full = Path.GetFullPath(folderPath);
        foreach (string envVar in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            string? oneDriveRoot = Environment.GetEnvironmentVariable(envVar);
            if (!string.IsNullOrWhiteSpace(oneDriveRoot) &&
                full.StartsWith(Path.GetFullPath(oneDriveRoot), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return full.Contains("\\OneDrive\\", StringComparison.OrdinalIgnoreCase);
    }

    public int GetOpenFileHandleCount(string vaultId) => _mountManager.GetOpenFileHandleCount(vaultId);

    public int GetTotalOpenFileHandleCount()
        => _mountManager.GetMountedVaultIds().Sum(id => _mountManager.GetOpenFileHandleCount(id));

    private static (List<string> Directories, List<string> Files) CollectSourceTreeWithoutFollowingReparsePoints(string folderPath)
    {
        string rootFull = Path.GetFullPath(folderPath);
        string rootPrefix = rootFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                            + Path.DirectorySeparatorChar;
        var reparsePoints = new List<string>();
        var directories = new List<string>();
        var files = new List<string>();

        if ((File.GetAttributes(rootFull) & FileAttributes.ReparsePoint) != 0)
        {
            reparsePoints.Add(rootFull);
        }
        else
        {
            var enumOpts = new EnumerationOptions
            {
                RecurseSubdirectories = false,
                AttributesToSkip = 0
            };
            var pending = new Queue<string>();
            pending.Enqueue(rootFull);

            while (pending.Count > 0)
            {
                string current = pending.Dequeue();
                var di = new DirectoryInfo(current);
                foreach (FileSystemInfo entry in di.EnumerateFileSystemInfos("*", enumOpts))
                {
                    string full = Path.GetFullPath(entry.FullName);
                    if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        reparsePoints.Add(full);
                        continue;
                    }

                    if (!full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException($"Refusing to traverse path outside '{rootFull}': '{full}'.");

                    if ((entry.Attributes & FileAttributes.Directory) != 0)
                    {
                        directories.Add(full);
                        pending.Enqueue(full);
                    }
                    else
                    {
                        files.Add(full);
                    }
                }
            }
        }

        if (reparsePoints.Count > 0)
        {
            throw new InvalidOperationException(
                "Cannot protect folder because it contains junctions or symbolic links (reparse points), which are not supported: " +
                string.Join(", ", reparsePoints));
        }

        return (directories, files);
    }

    private static void PrecheckSourceFilesAccessible(IEnumerable<string> files)
    {
        foreach (string file in files)
        {
            try
            {
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw new UnauthorizedAccessException(
                    $"Cannot protect folder because access to '{Path.GetFileName(file)}' ({file}) was denied. Check permissions on this file and try again.",
                    ex);
            }
            catch (IOException ex)
            {
                throw new IOException(
                    $"Cannot protect folder because '{Path.GetFileName(file)}' ({file}) is currently open in another application. Close all open files in this folder and try again.",
                    ex);
            }
        }
    }

    public async Task<VaultViewModel> ProtectFolderAsync(string folderPath, SecureString password)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { return await ProtectFolderAsync(folderPath, pwBytes); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public async Task<VaultViewModel> ProtectFolderAsync(
        string folderPath,
        byte[] passwordUtf8,
        Action<string>? injectFailureBeforeVerification = null,
        Action? injectFailureBeforeLauncherCommit = null,
        ProtectionTransactionPhase? simulatePowerLossAfterPhase = null)
    {
        folderPath = Path.GetFullPath(folderPath.TrimEnd('\\'));
        if (!Directory.Exists(folderPath))
            throw new DirectoryNotFoundException($"Folder not found: {folderPath}");

        VaultMountManager.EnsureNtfsVolume(folderPath);

        if (Vaults.Any(v => v.OriginalFolderPath.Equals(folderPath, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("This folder is already protected by FolderVault.");

        string displayName = Path.GetFileName(folderPath);
        if (string.IsNullOrWhiteSpace(displayName))
            throw new InvalidOperationException("Cannot protect a drive root directory. Select a folder instead.");

        var (_, precheckFiles) = CollectSourceTreeWithoutFollowingReparsePoints(folderPath);
        PrecheckSourceFilesAccessible(precheckFiles);

        string vaultId = Guid.NewGuid().ToString("N");
        string vaultStoreDir = GetVaultStoreDir(vaultId);
        string blobsDir = Path.Combine(vaultStoreDir, "blobs");
        string stagedDeleteDir = folderPath + $".fv_pending_delete_{vaultId}";
        string stubPath = GetStubPath(folderPath);
        Directory.CreateDirectory(blobsDir);

        var txn = new ProtectionTransactionRecord
        {
            VaultId = vaultId,
            DisplayName = displayName,
            OriginalFolderPath = folderPath,
            StagedDeletePath = stagedDeleteDir,
            StubPath = stubPath,
            VaultStoreDir = vaultStoreDir,
            Phase = ProtectionTransactionPhase.Encrypting,
            StartedUtc = DateTime.UtcNow,
            UpdatedUtc = DateTime.UtcNow
        };
        SaveTransactionAtomic(txn);

        var metadata = new VaultMetadata
        {
            FormatVersion = VaultCrypto.AuthenticatedFormatVersion,
            VaultId = vaultId,
            DisplayName = displayName,
            OriginalFolderPath = folderPath,
            CreatedUtc = DateTime.UtcNow
        };

        byte[] masterKey = await Task.Run(() => VaultCrypto.CreateWrappedMasterKey(passwordUtf8, metadata));
        byte[] manifestKey = VaultCrypto.DeriveManifestKey(masterKey, vaultId);
        byte[] contentRootKey = VaultCrypto.DeriveContentRootKey(masterKey, vaultId);

        var expectedHashes = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
        bool renamedToStage = false;
        bool settingsCommitted = false;

        try
        {
            await Task.Run(() =>
            {
                var manifest = new VaultManifest
                {
                    MetadataMacRequired = true,
                    MinMetadataFormatVersion = VaultCrypto.AuthenticatedFormatVersion
                };
                VaultGroupJournal.EnsureEpochInitialized(manifest);
                long now = DateTime.UtcNow.ToFileTimeUtc();
                manifest.Entries["\\"] = new VaultEntry
                {
                    VirtualPath = "\\",
                    IsDirectory = true,
                    FileIndex = 1,
                    FileAttributes = (uint)FileAttributes.Directory,
                    CreationTimeUtcFileTime = now,
                    LastAccessTimeUtcFileTime = now,
                    LastWriteTimeUtcFileTime = now,
                    ChangeTimeUtcFileTime = now
                };

                var (sourceDirs, sourceFiles) = CollectSourceTreeWithoutFollowingReparsePoints(folderPath);

                foreach (string dir in sourceDirs)
                {
                    string rel = "\\" + Path.GetRelativePath(folderPath, dir).Replace('/', '\\');
                    var di = new DirectoryInfo(dir);
                    manifest.Entries[rel] = new VaultEntry
                    {
                        VirtualPath = rel,
                        IsDirectory = true,
                        FileIndex = manifest.AllocateFileIndex(),
                        FileAttributes = (uint)di.Attributes | (uint)FileAttributes.Directory,
                        CreationTimeUtcFileTime = di.CreationTimeUtc.ToFileTimeUtc(),
                        LastAccessTimeUtcFileTime = di.LastAccessTimeUtc.ToFileTimeUtc(),
                        LastWriteTimeUtcFileTime = di.LastWriteTimeUtc.ToFileTimeUtc(),
                        ChangeTimeUtcFileTime = di.LastWriteTimeUtc.ToFileTimeUtc()
                    };
                }

                byte[] copyBuf = new byte[ChunkedFileStore.PlaintextChunkSize * 64];
                try
                {
                    foreach (string file in sourceFiles)
                    {
                        string rel = "\\" + Path.GetRelativePath(folderPath, file).Replace('/', '\\');
                        var fi = new FileInfo(file);
                        Guid blobId = Guid.NewGuid();
                        string blobPath = Path.Combine(blobsDir, blobId.ToString("N") + ".fvb");

                        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                        using (var store = ChunkedFileStore.CreateNew(blobPath, blobId, contentRootKey))
                        using (var src = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
                        {
                            long offset = 0;
                            while (true)
                            {
                                int totalRead = 0;
                                while (totalRead < copyBuf.Length)
                                {
                                    int n = src.Read(copyBuf, totalRead, copyBuf.Length - totalRead);
                                    if (n == 0) break;
                                    totalRead += n;
                                }
                                if (totalRead == 0) break;

                                sha.AppendData(copyBuf, 0, totalRead);
                                store.Write(offset, copyBuf.AsSpan(0, totalRead));
                                offset += totalRead;
                            }
                            store.Flush();
                        }

                        expectedHashes[rel] = sha.GetHashAndReset();

                        manifest.Entries[rel] = new VaultEntry
                        {
                            VirtualPath = rel,
                            IsDirectory = false,
                            BlobId = blobId,
                            FileIndex = manifest.AllocateFileIndex(),
                            PlaintextSize = fi.Length,
                            FileAttributes = (uint)(fi.Attributes & ~FileAttributes.Directory),
                            CreationTimeUtcFileTime = fi.CreationTimeUtc.ToFileTimeUtc(),
                            LastAccessTimeUtcFileTime = fi.LastAccessTimeUtc.ToFileTimeUtc(),
                            LastWriteTimeUtcFileTime = fi.LastWriteTimeUtc.ToFileTimeUtc(),
                            ChangeTimeUtcFileTime = fi.LastWriteTimeUtc.ToFileTimeUtc()
                        };
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(copyBuf);
                }

                VaultCrypto.SaveEncryptedManifest(Path.Combine(vaultStoreDir, "manifest.enc"), manifest, manifestKey, vaultId);
                SaveVaultMetadataAtomic(vaultStoreDir, metadata, masterKey);

                if (simulatePowerLossAfterPhase == ProtectionTransactionPhase.Encrypting)
                    throw new SimulatedPowerLossException(ProtectionTransactionPhase.Encrypting);

                injectFailureBeforeVerification?.Invoke(vaultStoreDir);

                VerifyVaultIntegrityFromDisk(vaultStoreDir, passwordUtf8, expectedHashes);
                AdvanceTransactionPhase(txn, ProtectionTransactionPhase.Verified);
                if (simulatePowerLossAfterPhase == ProtectionTransactionPhase.Verified)
                    throw new SimulatedPowerLossException(ProtectionTransactionPhase.Verified);

                Directory.Move(folderPath, stagedDeleteDir);
                renamedToStage = true;
                AdvanceTransactionPhase(txn, ProtectionTransactionPhase.RenamedToStage);
                if (simulatePowerLossAfterPhase == ProtectionTransactionPhase.RenamedToStage)
                    throw new SimulatedPowerLossException(ProtectionTransactionPhase.RenamedToStage);

                injectFailureBeforeLauncherCommit?.Invoke();

                WriteStubPointer(metadata);
                AdvanceTransactionPhase(txn, ProtectionTransactionPhase.LauncherWritten);
                if (simulatePowerLossAfterPhase == ProtectionTransactionPhase.LauncherWritten)
                    throw new SimulatedPowerLossException(ProtectionTransactionPhase.LauncherWritten);

                Settings.RegisteredVaultIds.Add(vaultId);
                SaveSettings();
                settingsCommitted = true;
                AdvanceTransactionPhase(txn, ProtectionTransactionPhase.SettingsCommitted);
                if (simulatePowerLossAfterPhase == ProtectionTransactionPhase.SettingsCommitted)
                    throw new SimulatedPowerLossException(ProtectionTransactionPhase.SettingsCommitted);

                BestEffortDelete.DeleteDirectoryRecursive(stagedDeleteDir, Settings.BestEffortOverwriteOnHdd);
                AdvanceTransactionPhase(txn, ProtectionTransactionPhase.Completed);
                DeleteTransactionFile(vaultId);
            });
        }
        catch (SimulatedPowerLossException)
        {
            throw;
        }
        catch
        {
            if (!settingsCommitted)
            {
                Settings.RegisteredVaultIds.Remove(vaultId);
                try { if (File.Exists(stubPath)) File.Delete(stubPath); } catch { }
                if (renamedToStage && Directory.Exists(stagedDeleteDir) && !Directory.Exists(folderPath))
                {
                    try { Directory.Move(stagedDeleteDir, folderPath); } catch { }
                }

                QuarantineVaultStore(vaultStoreDir, $"failed_protect_{vaultId}");
                DeleteTransactionFile(vaultId);
            }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            CryptographicOperations.ZeroMemory(manifestKey);
            CryptographicOperations.ZeroMemory(contentRootKey);
        }

        var vm = new VaultViewModel
        {
            VaultId = vaultId,
            DisplayName = displayName,
            OriginalFolderPath = folderPath,
            VaultStoreDirectory = vaultStoreDir,
            CreatedUtc = metadata.CreatedUtc,
            IsUnlocked = false
        };
        Vaults.Add(vm);
        StatusMessage?.Invoke($"Protected & verified '{displayName}' ({expectedHashes.Count} files).");
        return vm;
    }

    /// <summary>
    /// Startup transaction & orphan recovery (v2.4):
    /// - NEVER deletes a staged plaintext directory without full cryptographic verification.
    /// - NEVER silently deletes a malformed or truncated .ptxn.json journal; preserves it in
    ///   RecoveryQuarantine\, scans for matching .fv_pending_delete_* directories, and surfaces a
    ///   PendingRecoveryItem with full artifact detection.
    /// </summary>
    private static bool SafeDirectoryExists(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try { return Directory.Exists(path); } catch { return false; }
    }

    private static bool SafeFileExists(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try { return File.Exists(path); } catch { return false; }
    }

    public void RunStartupRecovery()
    {
        PendingRecoveries.Clear();
        StartupWarnings.Clear();
        var activeTxnVaultIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (Directory.Exists(_transactionsRoot))
        {
            IEnumerable<string> txnFiles;
            try { txnFiles = Directory.EnumerateFiles(_transactionsRoot, "*.ptxn.json").ToList(); }
            catch (Exception ex)
            {
                StartupWarnings.Add($"Could not enumerate recovery transactions: {ex.Message}");
                txnFiles = Array.Empty<string>();
            }

            foreach (string txnFile in txnFiles)
            {
                ProtectionTransactionRecord? txn = null;
                try
                {
                    byte[] raw = File.ReadAllBytes(txnFile);
                    if (raw.Length > 0)
                    {
                        try
                        {
                            txn = JsonSerializer.Deserialize<ProtectionTransactionRecord>(raw);
                        }
                        catch (JsonException)
                        {
                            txn = null;
                        }
                    }

                    if (txn == null || string.IsNullOrWhiteSpace(txn.VaultId) || string.IsNullOrWhiteSpace(txn.OriginalFolderPath))
                    {
                        // v2.4 Issue #2: Preserve malformed/truncated journal in RecoveryQuarantine\ and scan artifacts!
                        string inferredVaultId = InferVaultIdFromTransactionFilename(txnFile);
                        if (!string.IsNullOrEmpty(inferredVaultId))
                            activeTxnVaultIds.Add(inferredVaultId);
                        HandleCorruptedTransactionJournal(txnFile, inferredVaultId);
                        continue;
                    }

                    activeTxnVaultIds.Add(txn.VaultId);
                    RecoverProtectionTransaction(txn, txnFile);
                }
                catch (Exception ex)
                {
                    string fallbackVaultId = !string.IsNullOrWhiteSpace(txn?.VaultId)
                        ? txn.VaultId
                        : InferVaultIdFromTransactionFilename(txnFile);
                    if (!string.IsNullOrEmpty(fallbackVaultId))
                        activeTxnVaultIds.Add(fallbackVaultId);

                    string display = !string.IsNullOrWhiteSpace(txn?.DisplayName)
                        ? txn.DisplayName
                        : fallbackVaultId;

                    PendingRecoveries.Add(new PendingRecoveryItem
                    {
                        Kind = PendingRecoveryKind.FailedStartupRecovery,
                        VaultId = fallbackVaultId,
                        DisplayName = string.IsNullOrEmpty(display) ? "Unknown Folder" : display,
                        OriginalFolderPath = txn?.OriginalFolderPath ?? string.Empty,
                        StagedDeletePath = txn?.StagedDeletePath ?? string.Empty,
                        StubPath = txn?.StubPath ?? string.Empty,
                        VaultStoreDir = txn?.VaultStoreDir ?? string.Empty,
                        TransactionFilePath = txnFile,
                        OriginalFolderExists = SafeDirectoryExists(txn?.OriginalFolderPath),
                        StagedDeleteExists = SafeDirectoryExists(txn?.StagedDeletePath),
                        LauncherExists = SafeFileExists(txn?.StubPath),
                        VaultStoreExists = SafeDirectoryExists(txn?.VaultStoreDir),
                        ErrorMessage = $"{ex.GetType().Name}: {ex.Message}",
                        WarningMessage =
                            $"Startup recovery failed for '{display}': {ex.Message}\n" +
                            $"Transaction journal preserved at: {txnFile}\n" +
                            $"Original path: {txn?.OriginalFolderPath ?? "(unknown)"}\n" +
                            $"Staged path: {txn?.StagedDeletePath ?? "(unknown)"}\n" +
                            $"Vault store: {txn?.VaultStoreDir ?? "(unknown)"}"
                    });
                }
            }
        }

        if (_settingsCorruptedOnStartup)
        {
            StartupWarnings.Add("settings.json could not be read, was renamed to settings.corrupt-*.json, and registered vaults were rebuilt from disk.");
        }

        // Recover orphaned vault stores not listed in settings.json and not owned by an active transaction
        if (Directory.Exists(_vaultsRoot))
        {
            IEnumerable<string> vaultDirs;
            try { vaultDirs = Directory.EnumerateDirectories(_vaultsRoot).ToList(); }
            catch (Exception ex)
            {
                StartupWarnings.Add($"Could not enumerate vault stores: {ex.Message}");
                vaultDirs = Array.Empty<string>();
            }

            foreach (string dir in vaultDirs)
            {
                string vaultId = Path.GetFileName(dir);
                if (activeTxnVaultIds.Contains(vaultId))
                    continue;
                if (Settings.RegisteredVaultIds.Contains(vaultId, StringComparer.OrdinalIgnoreCase))
                    continue;

                try
                {
                    RecoverOrphanedVaultStore(dir, vaultId);
                }
                catch (Exception ex)
                {
                    PendingRecoveries.Add(new PendingRecoveryItem
                    {
                        Kind = PendingRecoveryKind.FailedStartupRecovery,
                        VaultId = vaultId,
                        DisplayName = vaultId,
                        VaultStoreDir = dir,
                        VaultStoreExists = SafeDirectoryExists(dir),
                        ErrorMessage = $"{ex.GetType().Name}: {ex.Message}",
                        WarningMessage =
                            $"Startup recovery failed for vault store '{dir}': {ex.Message}"
                    });
                }
            }
        }

        // Standard recovery for registered vaults (vault.meta.bak + missing .fvault stubs)
        foreach (string vaultId in Settings.RegisteredVaultIds.ToList())
        {
            if (activeTxnVaultIds.Contains(vaultId))
                continue;
            if (_mountManager.IsMounted(vaultId))
                continue;

            string dir = GetVaultStoreDir(vaultId);
            if (!Directory.Exists(dir)) continue;

            try
            {
                var meta = LoadVaultMetadataWithRecovery(dir);
                string metaTmp = Path.Combine(dir, "vault.meta.tmp");
                if (File.Exists(metaTmp)) File.Delete(metaTmp);

                string stubPath = GetStubPath(meta.OriginalFolderPath);
                if (!File.Exists(stubPath) && !Directory.Exists(meta.OriginalFolderPath))
                    WriteStubPointer(meta);
            }
            catch (Exception ex)
            {
                PendingRecoveries.Add(new PendingRecoveryItem
                {
                    Kind = PendingRecoveryKind.FailedStartupRecovery,
                    VaultId = vaultId,
                    DisplayName = vaultId,
                    VaultStoreDir = dir,
                    VaultStoreExists = SafeDirectoryExists(dir),
                    ErrorMessage = $"{ex.GetType().Name}: {ex.Message}",
                    WarningMessage =
                        $"Startup check failed for registered vault '{vaultId}' at '{dir}': {ex.Message}"
                });
            }
        }
    }

    private void RecoverProtectionTransaction(ProtectionTransactionRecord txn, string txnFile)
    {
        string effectiveVaultStoreDir = txn.VaultStoreDir;
        string effectiveStagedPath = txn.StagedDeletePath;
        string effectiveOriginalPath = txn.OriginalFolderPath;
        string effectiveStubPath = txn.StubPath;

        if (!string.IsNullOrWhiteSpace(txn.VaultId))
        {
            string localVaultStoreDir = GetVaultStoreDir(txn.VaultId);
            if (Directory.Exists(localVaultStoreDir) &&
                (string.IsNullOrWhiteSpace(effectiveVaultStoreDir) ||
                 !Path.GetFullPath(effectiveVaultStoreDir.TrimEnd('\\'))
                     .Equals(Path.GetFullPath(localVaultStoreDir.TrimEnd('\\')), StringComparison.OrdinalIgnoreCase)))
            {
                effectiveVaultStoreDir = localVaultStoreDir;
                string relocatedStaged = FindMatchingStagedDirectory(txn.VaultId, originalPath: string.Empty);
                if (!string.IsNullOrEmpty(relocatedStaged))
                {
                    effectiveStagedPath = relocatedStaged;
                    int marker = relocatedStaged.IndexOf(".fv_pending_delete_", StringComparison.OrdinalIgnoreCase);
                    if (marker > 0)
                    {
                        effectiveOriginalPath = relocatedStaged[..marker];
                        effectiveStubPath = GetStubPath(effectiveOriginalPath);
                    }
                }
            }
        }

        switch (txn.Phase)
        {
            case ProtectionTransactionPhase.Completed:
                try { File.Delete(txnFile); } catch { }
                break;

            case ProtectionTransactionPhase.Encrypting:
            case ProtectionTransactionPhase.Verified:
            case ProtectionTransactionPhase.RenamedToStage:
            case ProtectionTransactionPhase.LauncherWritten:
                // Safe non-destructive rollback: restore staged folder -> OriginalFolderPath, preserve encrypted artifacts
                try { if (!string.IsNullOrWhiteSpace(effectiveStubPath) && File.Exists(effectiveStubPath)) File.Delete(effectiveStubPath); } catch { }

                if (!string.IsNullOrWhiteSpace(effectiveStagedPath) &&
                    Directory.Exists(effectiveStagedPath) &&
                    !Directory.Exists(effectiveOriginalPath))
                {
                    Directory.Move(effectiveStagedPath, effectiveOriginalPath);
                }

                if (Settings.RegisteredVaultIds.RemoveAll(id => id.Equals(txn.VaultId, StringComparison.OrdinalIgnoreCase)) > 0)
                    SaveSettings();

                QuarantineVaultStore(effectiveVaultStoreDir, $"recovered_precommit_{txn.Phase}_{txn.VaultId}");
                try { File.Delete(txnFile); } catch { }
                break;

            case ProtectionTransactionPhase.SettingsCommitted:
                // v2.4 Issue #1: NEVER delete StagedDeletePath automatically during startup!
                // Full cryptographic verification requires the user's password.
                if (string.IsNullOrWhiteSpace(effectiveStagedPath) || !Directory.Exists(effectiveStagedPath))
                {
                    // Staged plaintext is already gone; simply clean up completed journal
                    try { File.Delete(txnFile); } catch { }
                    break;
                }

                PendingRecoveries.Add(new PendingRecoveryItem
                {
                    Kind = PendingRecoveryKind.PendingPostCommitVerification,
                    VaultId = txn.VaultId,
                    DisplayName = txn.DisplayName,
                    OriginalFolderPath = effectiveOriginalPath,
                    StagedDeletePath = effectiveStagedPath,
                    StubPath = effectiveStubPath,
                    VaultStoreDir = effectiveVaultStoreDir,
                    TransactionFilePath = txnFile,
                    OriginalFolderExists = SafeDirectoryExists(effectiveOriginalPath),
                    StagedDeleteExists = SafeDirectoryExists(effectiveStagedPath),
                    LauncherExists = SafeFileExists(effectiveStubPath),
                    VaultStoreExists = SafeDirectoryExists(effectiveVaultStoreDir),
                    WarningMessage =
                        $"Protection of '{txn.DisplayName}' was interrupted after committing settings. " +
                        "The staged original plaintext folder has been preserved safely. Enter your password to run full " +
                        "cryptographic verification of the encrypted vault before removing the staged copy, or roll back to restore the original folder."
                });
                break;
        }
    }

    /// <summary>
    /// v2.4 Issue #1: Performs FULL cryptographic verification of a SettingsCommitted vault
    /// (vault.meta unwrap, AES-256-GCM manifest.enc authentication, every referenced FVB2 blob's
    /// 64-byte HMAC header, expected logical length, and every 64 KiB AES-256-GCM chunk)
    /// BEFORE deleting StagedDeletePath. If ANY check fails, StagedDeletePath is preserved untouched!
    /// </summary>
    public async Task<bool> CompletePendingPostCommitRecoveryAsync(PendingRecoveryItem item, SecureString password)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { return await CompletePendingPostCommitRecoveryAsync(item, pwBytes); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public async Task<bool> CompletePendingPostCommitRecoveryAsync(PendingRecoveryItem item, byte[] passwordUtf8)
    {
        if (item.Kind != PendingRecoveryKind.PendingPostCommitVerification)
            throw new InvalidOperationException("Item is not a PendingPostCommitVerification recovery.");

        // Throws CryptographicException / InvalidDataException / FileNotFoundException on ANY corruption;
        // returns false on wrong password. In ALL failure cases, StagedDeletePath is NEVER deleted!
        bool verified = await Task.Run(() => VerifyCommittedVaultCryptographically(item.VaultStoreDir, passwordUtf8));
        if (!verified)
            return false;

        // 100% cryptographically verified! Safe to ensure registration, launcher, and remove staged plaintext.
        var meta = LoadVaultMetadataWithRecovery(item.VaultStoreDir);
        if (!Settings.RegisteredVaultIds.Contains(meta.VaultId, StringComparer.OrdinalIgnoreCase))
        {
            Settings.RegisteredVaultIds.Add(meta.VaultId);
            SaveSettings();
        }

        if (!File.Exists(item.StubPath))
            WriteStubPointer(meta);

        if (Directory.Exists(item.StagedDeletePath))
            BestEffortDelete.DeleteDirectoryRecursive(item.StagedDeletePath, Settings.BestEffortOverwriteOnHdd);

        try { if (File.Exists(item.TransactionFilePath)) File.Delete(item.TransactionFilePath); } catch { }
        PendingRecoveries.Remove(item);
        LoadRegisteredVaults();
        StatusMessage?.Invoke($"Verified '{item.DisplayName}' cryptographically and cleaned up staged folder.");
        return true;
    }

    /// <summary>
    /// Full cryptographic verification of a vault on disk (no presence/size shortcuts!):
    /// 1. Loads & validates vault.meta (with .bak fallback) and enforces KDF bounds.
    /// 2. Unwraps MasterKey with passwordUtf8 (verifies AES-256-GCM tag + AAD).
    /// 3. Authenticates & decrypts manifest.enc via AES-256-GCM (with manifest.enc.bak fallback).
    /// 4. Opens EVERY referenced .fvb blob, verifies 64-byte FVB2 HMAC header + exact expectedManifestLength,
    ///    and decrypts/authenticates EVERY 64 KiB AES-256-GCM chunk from offset 0 to LogicalLength.
    /// </summary>
    public static bool VerifyCommittedVaultCryptographically(string vaultStoreDir, byte[] passwordUtf8)
    {
        if (!Directory.Exists(vaultStoreDir))
            throw new DirectoryNotFoundException($"Vault store directory missing: {vaultStoreDir}");

        _ = LoadVaultMetadataWithRecovery(vaultStoreDir);

        byte[]? masterKey = UnwrapAndVerifyVaultMetadata(
            vaultStoreDir, passwordUtf8, allowUpgradeLegacyMac: false, notify: null, out VaultMetadata diskMeta);
        if (masterKey == null)
            return false; // Wrong password or tampered wrapped key

        byte[] manifestKey = VaultCrypto.DeriveManifestKey(masterKey, diskMeta.VaultId);
        byte[] contentRootKey = VaultCrypto.DeriveContentRootKey(masterKey, diskMeta.VaultId);
        byte[] buf = new byte[ChunkedFileStore.PlaintextChunkSize];

        try
        {
            string manifestPath = Path.Combine(vaultStoreDir, "manifest.enc");
            if (!File.Exists(manifestPath) && !File.Exists(manifestPath + ".bak"))
                throw new FileNotFoundException("Both manifest.enc and manifest.enc.bak are missing.", manifestPath);

            VaultManifest manifest = VaultCrypto.LoadEncryptedManifest(manifestPath, manifestKey, diskMeta.VaultId);

            foreach (var entry in manifest.Entries.Values.Where(e => !e.IsDirectory))
            {
                string blobPath = Path.Combine(vaultStoreDir, "blobs", entry.BlobId.ToString("N") + ".fvb");
                if (!File.Exists(blobPath))
                    throw new FileNotFoundException($"Encrypted blob missing for '{entry.VirtualPath}'.", blobPath);

                // Verifies FVB2 64-byte HMAC header + physical size + exact manifest PlaintextSize
                using var store = ChunkedFileStore.OpenExisting(
                    blobPath,
                    entry.BlobId,
                    contentRootKey,
                    expectedManifestLength: entry.PlaintextSize,
                    keepWalOnRecovery: true);

                // Decrypt and authenticate EVERY 64 KiB AES-256-GCM chunk in the blob
                long offset = 0;
                while (offset < store.LogicalLength)
                {
                    int n = store.Read(offset, buf);
                    if (n <= 0)
                        throw new CryptographicException($"Unexpected EOF while verifying '{entry.VirtualPath}' at offset {offset}.");
                    offset += n;
                }

                if (offset != entry.PlaintextSize)
                    throw new CryptographicException($"Verified byte count ({offset}) did not match manifest size ({entry.PlaintextSize}) for '{entry.VirtualPath}'.");
            }

            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buf);
            CryptographicOperations.ZeroMemory(masterKey);
            CryptographicOperations.ZeroMemory(manifestKey);
            CryptographicOperations.ZeroMemory(contentRootKey);
        }
    }

    /// <summary>
    /// Safe non-destructive rollback for either a PendingPostCommitVerification (if verification failed)
    /// or a CorruptedTransactionJournal recovery: moves StagedDeletePath back to OriginalFolderPath
    /// and quarantines (never deletes) the encrypted vault store.
    /// </summary>
    public void RestoreStagedFolderFromRecovery(PendingRecoveryItem item)
    {
        if (string.IsNullOrWhiteSpace(item.StagedDeletePath) || !Directory.Exists(item.StagedDeletePath))
            throw new DirectoryNotFoundException($"Staged folder not found: {item.StagedDeletePath}");

        string targetOriginal = item.OriginalFolderPath;
        if (string.IsNullOrWhiteSpace(targetOriginal))
        {
            // Derive original folder path by stripping ".fv_pending_delete_<vaultId>" suffix
            int marker = item.StagedDeletePath.IndexOf(".fv_pending_delete_", StringComparison.OrdinalIgnoreCase);
            if (marker <= 0)
                throw new InvalidOperationException("Cannot determine original folder path from staged folder name.");
            targetOriginal = item.StagedDeletePath[..marker];
        }

        if (Directory.Exists(targetOriginal))
            throw new IOException($"Cannot restore staged folder because '{targetOriginal}' already exists.");

        if (!string.IsNullOrWhiteSpace(item.StubPath) && File.Exists(item.StubPath))
            File.Delete(item.StubPath);

        Directory.Move(item.StagedDeletePath, targetOriginal);

        if (!string.IsNullOrWhiteSpace(item.VaultId) &&
            Settings.RegisteredVaultIds.RemoveAll(id => id.Equals(item.VaultId, StringComparison.OrdinalIgnoreCase)) > 0)
        {
            SaveSettings();
        }

        if (!string.IsNullOrWhiteSpace(item.VaultStoreDir) && Directory.Exists(item.VaultStoreDir))
            QuarantineVaultStore(item.VaultStoreDir, $"rolled_back_recovery_{item.VaultId}");

        if (!string.IsNullOrWhiteSpace(item.TransactionFilePath) && File.Exists(item.TransactionFilePath))
            try { File.Delete(item.TransactionFilePath); } catch { }

        PendingRecoveries.Remove(item);
        LoadRegisteredVaults();
        StatusMessage?.Invoke($"Restored original folder safely to '{targetOriginal}'.");
    }

    /// <summary>
    /// v2.4 Issue #2: Quarantines malformed/truncated .ptxn.json (NEVER deletes it), scans for
    /// matching .fv_pending_delete_<vaultId> directories, inspects all 4 artifacts, and adds a
    /// PendingRecoveryItem without deleting any staged directory.
    /// </summary>
    private void HandleCorruptedTransactionJournal(string txnFile, string inferredVaultId)
    {
        string fileName = Path.GetFileName(txnFile);
        string quarantinePath = Path.Combine(
            _recoveryQuarantineRoot,
            $"{fileName}_{DateTime.UtcNow:yyyyMMddHHmmssfff}.corrupt.json");

        try
        {
            Directory.CreateDirectory(_recoveryQuarantineRoot);
            File.Move(txnFile, quarantinePath, overwrite: true);
        }
        catch
        {
            quarantinePath = txnFile;
        }

        string vaultStoreDir = string.IsNullOrEmpty(inferredVaultId) ? string.Empty : GetVaultStoreDir(inferredVaultId);
        bool vaultStoreExists = !string.IsNullOrEmpty(vaultStoreDir) && Directory.Exists(vaultStoreDir);

        string originalPath = string.Empty;
        string displayName = inferredVaultId;
        if (vaultStoreExists)
        {
            try
            {
                var meta = LoadVaultMetadataWithRecovery(vaultStoreDir);
                originalPath = meta.OriginalFolderPath;
                displayName = meta.DisplayName;
            }
            catch { }
        }

        // Scan for matching .fv_pending_delete_<vaultId> directory
        string detectedStagedPath = FindMatchingStagedDirectory(inferredVaultId, originalPath);
        if (string.IsNullOrEmpty(originalPath) && !string.IsNullOrEmpty(detectedStagedPath))
        {
            int marker = detectedStagedPath.IndexOf(".fv_pending_delete_", StringComparison.OrdinalIgnoreCase);
            if (marker > 0)
            {
                originalPath = detectedStagedPath[..marker];
                displayName = Path.GetFileName(originalPath);
            }
        }

        string stubPath = string.IsNullOrEmpty(originalPath) ? string.Empty : GetStubPath(originalPath);

        PendingRecoveries.Add(new PendingRecoveryItem
        {
            Kind = PendingRecoveryKind.CorruptedTransactionJournal,
            VaultId = inferredVaultId,
            DisplayName = string.IsNullOrEmpty(displayName) ? "Unknown Folder" : displayName,
            OriginalFolderPath = originalPath,
            StagedDeletePath = detectedStagedPath,
            StubPath = stubPath,
            VaultStoreDir = vaultStoreDir,
            QuarantinedJournalPath = quarantinePath,
            OriginalFolderExists = !string.IsNullOrEmpty(originalPath) && Directory.Exists(originalPath),
            StagedDeleteExists = !string.IsNullOrEmpty(detectedStagedPath) && Directory.Exists(detectedStagedPath),
            LauncherExists = !string.IsNullOrEmpty(stubPath) && File.Exists(stubPath),
            VaultStoreExists = vaultStoreExists,
            WarningMessage =
                $"A corrupted protection transaction journal was quarantined to '{quarantinePath}'. " +
                "No staged folders or encrypted vaults were deleted. Review the detected paths and restore your staged folder if needed."
        });
    }

    private string FindMatchingStagedDirectory(string vaultId, string originalPath)
    {
        if (string.IsNullOrWhiteSpace(vaultId))
            return string.Empty;

        string pattern = $"*.fv_pending_delete_{vaultId}";
        var candidateParents = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(originalPath))
        {
            string? parent = Path.GetDirectoryName(originalPath);
            if (!string.IsNullOrWhiteSpace(parent) && Directory.Exists(parent))
                candidateParents.Add(parent);
        }

        foreach (string root in _recoverySearchRoots)
        {
            if (Directory.Exists(root))
                candidateParents.Add(root);
        }

        foreach (string parent in candidateParents)
        {
            try
            {
                string? match = Directory.EnumerateDirectories(parent, pattern, SearchOption.TopDirectoryOnly).FirstOrDefault();
                if (!string.IsNullOrEmpty(match))
                    return match;
            }
            catch { }
        }

        return string.Empty;
    }

    private static string InferVaultIdFromTransactionFilename(string txnFile)
    {
        string name = Path.GetFileName(txnFile);
        const string suffix = ".ptxn.json";
        return name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
            ? name[..^suffix.Length]
            : Path.GetFileNameWithoutExtension(name);
    }

    private void RecoverOrphanedVaultStore(string vaultStoreDir, string vaultId)
    {
        try
        {
            var meta = LoadVaultMetadataWithRecovery(vaultStoreDir);
            string manifestPath = Path.Combine(vaultStoreDir, "manifest.enc");
            string manifestBak = manifestPath + ".bak";
            bool hasManifest = File.Exists(manifestPath) || File.Exists(manifestBak);

            if (hasManifest)
            {
                if (!Settings.RegisteredVaultIds.Contains(meta.VaultId, StringComparer.OrdinalIgnoreCase))
                {
                    Settings.RegisteredVaultIds.Add(meta.VaultId);
                    SaveSettings();
                }

                if (!Directory.Exists(meta.OriginalFolderPath))
                {
                    string stubPath = GetStubPath(meta.OriginalFolderPath);
                    if (!File.Exists(stubPath))
                        WriteStubPointer(meta);
                }
                else
                {
                    StatusMessage?.Invoke(
                        $"Warning: a folder already exists at {meta.OriginalFolderPath}; rename it before unlocking.");
                }
                return;
            }
        }
        catch { }

        QuarantineVaultStore(vaultStoreDir, $"orphan_vault_{vaultId}");
    }

    private void QuarantineVaultStore(string vaultStoreDir, string prefix)
    {
        if (!Directory.Exists(vaultStoreDir)) return;
        string quarantinePath = Path.Combine(_archivesRoot, $"{prefix}_{DateTime.UtcNow:yyyyMMddHHmmssfff}");
        try { Directory.Move(vaultStoreDir, quarantinePath); } catch { }
        RefreshArchives();
    }

    private void AdvanceTransactionPhase(ProtectionTransactionRecord txn, ProtectionTransactionPhase nextPhase)
    {
        txn.Phase = nextPhase;
        txn.UpdatedUtc = DateTime.UtcNow;
        SaveTransactionAtomic(txn);
    }

    private void SaveTransactionAtomic(ProtectionTransactionRecord txn)
    {
        string path = GetTransactionPath(txn.VaultId);
        string tmp = path + ".tmp";
        WriteAllBytesFlushed(tmp, JsonSerializer.SerializeToUtf8Bytes(txn, JsonOpts));
        File.Move(tmp, path, overwrite: true);
    }

    private void DeleteTransactionFile(string vaultId)
    {
        string path = GetTransactionPath(vaultId);
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private static void VerifyVaultIntegrityFromDisk(
        string vaultStoreDir,
        byte[] passwordUtf8,
        Dictionary<string, byte[]> expectedHashes)
    {
        byte[]? verifiedMk = UnwrapAndVerifyVaultMetadata(
            vaultStoreDir, passwordUtf8, allowUpgradeLegacyMac: false, notify: null, out VaultMetadata diskMeta);
        if (verifiedMk == null)
            throw new CryptographicException("Independent verification failed: unable to unwrap Master Key from disk.");

        byte[] verifiedManifestKey = VaultCrypto.DeriveManifestKey(verifiedMk, diskMeta.VaultId);
        byte[] verifiedContentKey = VaultCrypto.DeriveContentRootKey(verifiedMk, diskMeta.VaultId);
        byte[] buf = new byte[ChunkedFileStore.PlaintextChunkSize];

        try
        {
            var manifest = VaultCrypto.LoadEncryptedManifest(
                Path.Combine(vaultStoreDir, "manifest.enc"),
                verifiedManifestKey,
                diskMeta.VaultId);

            int verifiedFiles = 0;
            foreach (var entry in manifest.Entries.Values.Where(e => !e.IsDirectory))
            {
                string blobPath = Path.Combine(vaultStoreDir, "blobs", entry.BlobId.ToString("N") + ".fvb");
                using var store = ChunkedFileStore.OpenExisting(blobPath, entry.BlobId, verifiedContentKey, entry.PlaintextSize);
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

                long offset = 0;
                while (offset < store.LogicalLength)
                {
                    int n = store.Read(offset, buf);
                    if (n <= 0) break;
                    sha.AppendData(buf, 0, n);
                    offset += n;
                }

                byte[] actualHash = sha.GetHashAndReset();
                if (!expectedHashes.TryGetValue(entry.VirtualPath, out byte[]? expected) ||
                    !CryptographicOperations.FixedTimeEquals(actualHash, expected))
                {
                    throw new CryptographicException($"Independent SHA-256 verification failed for '{entry.VirtualPath}'.");
                }
                verifiedFiles++;
            }

            if (verifiedFiles != expectedHashes.Count)
                throw new CryptographicException($"Verification file-count mismatch ({verifiedFiles} vs {expectedHashes.Count}).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buf);
            CryptographicOperations.ZeroMemory(verifiedMk);
            CryptographicOperations.ZeroMemory(verifiedManifestKey);
            CryptographicOperations.ZeroMemory(verifiedContentKey);
        }
    }

    public async Task<bool> UnlockVaultAsync(
        string vaultId,
        SecureString password,
        bool openInExplorer = true,
        string? confirmedRelocatedFolderPath = null)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { return await UnlockVaultAsync(vaultId, pwBytes, openInExplorer, confirmedRelocatedFolderPath); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public async Task<bool> UnlockVaultAsync(
        string vaultId,
        byte[] passwordUtf8,
        bool openInExplorer = true,
        string? confirmedRelocatedFolderPath = null)
    {
        var vm = Vaults.FirstOrDefault(v => v.VaultId == vaultId)
                 ?? throw new InvalidOperationException("Protected folder not found in registry.");

        if (vm.IsUnlocked)
        {
            if (openInExplorer) OpenFolderInExplorer(vm.OriginalFolderPath);
            return true;
        }

        if (!VaultMountManager.IsWinFspInstalled(out _))
        {
            throw new InvalidOperationException(
                "WinFsp is not installed. Please install WinFsp from https://winfsp.dev/rel/ to mount protected folders.");
        }

        VaultMetadata metadata = null!;
        byte[]? masterKey = await Task.Run(() => UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, passwordUtf8, allowUpgradeLegacyMac: true,
            msg => StatusMessage?.Invoke(msg), out metadata));
        if (masterKey == null)
            return false;

        try
        {
            if (!string.IsNullOrWhiteSpace(confirmedRelocatedFolderPath))
            {
                string newPath = Path.GetFullPath(confirmedRelocatedFolderPath.TrimEnd('\\'));
                VaultMountManager.EnsureNtfsVolume(newPath);
                if (!newPath.Equals(metadata.OriginalFolderPath, StringComparison.OrdinalIgnoreCase))
                {
                    metadata.OriginalFolderPath = newPath;
                    metadata.DisplayName = Path.GetFileName(newPath);
                    await Task.Run(() =>
                    {
                        VaultCrypto.WrapMasterKey(passwordUtf8, masterKey, metadata);
                        SaveVaultMetadataAtomic(vm.VaultStoreDirectory, metadata, masterKey);
                    });
                    vm.OriginalFolderPath = metadata.OriginalFolderPath;
                    vm.DisplayName = metadata.DisplayName;
                }
            }

            string stubPath = GetStubPath(vm.OriginalFolderPath);
            bool stubRemoved = false;
            try
            {
                if (File.Exists(stubPath))
                {
                    File.Delete(stubPath);
                    stubRemoved = true;
                }

                SafeExceptionLogger.RegisterSensitiveRoot(vm.OriginalFolderPath);
                SafeExceptionLogger.RegisterSensitiveRoot(vm.VaultStoreDirectory);
                _mountManager.MountVault(
                    vm.VaultId,
                    vm.DisplayName,
                    vm.VaultStoreDirectory,
                    vm.OriginalFolderPath,
                    masterKey,
                    msg => StatusMessage?.Invoke(msg));

                vm.IsUnlocked = true;
                vm.UnlockedAtUtc = DateTime.UtcNow;
                vm.ConflictWarning = null;
                StatusMessage?.Invoke($"Unlocked '{vm.DisplayName}'.");

                if (openInExplorer)
                    OpenFolderInExplorer(vm.OriginalFolderPath);

                return true;
            }
            catch
            {
                if (stubRemoved && !File.Exists(stubPath))
                {
                    try { WriteStubPointer(metadata); } catch { }
                }
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    public async Task<bool> RecoverVaultManifestFromBackupAsync(string vaultId, SecureString password)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { return await RecoverVaultManifestFromBackupAsync(vaultId, pwBytes); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public async Task<bool> RecoverVaultManifestFromBackupAsync(string vaultId, byte[] passwordUtf8)
    {
        var vm = Vaults.FirstOrDefault(v => v.VaultId == vaultId)
                 ?? throw new InvalidOperationException("Protected folder not found in registry.");

        VaultMetadata metadata = null!;
        byte[]? masterKey = await Task.Run(() => UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, passwordUtf8, allowUpgradeLegacyMac: false,
            msg => StatusMessage?.Invoke(msg), out metadata, useBackupManifestForPolicy: true));
        if (masterKey == null)
            return false;

        byte[] manifestKey = VaultCrypto.DeriveManifestKey(masterKey, vaultId);
        try
        {
            string manifestPath = Path.Combine(vm.VaultStoreDirectory, "manifest.enc");
            await Task.Run(() =>
            {
                VaultManifest recovered = VaultCrypto.RecoverManifestFromBackup(manifestPath, manifestKey, vaultId);
                UpgradeMetadataAndManifestToCurrent(
                    vm.VaultStoreDirectory,
                    passwordUtf8,
                    masterKey,
                    manifestKey,
                    metadata,
                    recovered,
                    updateManifest: true,
                    msg => StatusMessage?.Invoke(msg));
            });
            StatusMessage?.Invoke($"Loaded backup index for '{vm.DisplayName}'.");
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            CryptographicOperations.ZeroMemory(manifestKey);
        }
    }

    public VaultViewModel? ResolveStubFile(string stubPath, out string? relocatedFolderPath)
    {
        relocatedFolderPath = null;
        if (!File.Exists(stubPath))
            return null;

        try
        {
            string fullStubPath = Path.GetFullPath(stubPath);
            var stub = JsonSerializer.Deserialize<VaultStubPointer>(File.ReadAllText(fullStubPath));
            if (stub == null || string.IsNullOrWhiteSpace(stub.VaultId))
                return null;

            var vm = Vaults.FirstOrDefault(v => v.VaultId.Equals(stub.VaultId, StringComparison.OrdinalIgnoreCase));
            if (vm == null) return null;

            string derivedFolderPath = Path.ChangeExtension(fullStubPath, null);
            if (!vm.OriginalFolderPath.Equals(derivedFolderPath, StringComparison.OrdinalIgnoreCase))
                relocatedFolderPath = derivedFolderPath;

            return vm;
        }
        catch { return null; }
    }

    public EncryptedVaultFileSystem.FileSystemCallbackTimings? TakeAndResetFileSystemTimings(string vaultId)
        => _mountManager.TakeAndResetFileSystemTimings(vaultId);

    public LockAttemptResult TryLockVault(string vaultId, bool force, out int openFileHandles)
    {
        openFileHandles = 0;
        var vm = Vaults.FirstOrDefault(v => v.VaultId == vaultId);
        if (vm == null) return LockAttemptResult.NotFound;
        if (!vm.IsUnlocked) return LockAttemptResult.Locked;

        _mountManager.FlushVault(vaultId);
        openFileHandles = _mountManager.GetOpenFileHandleCount(vaultId);
        if (openFileHandles > 0 && !force)
            return LockAttemptResult.BlockedByOpenHandles;

        _mountManager.UnmountVault(vaultId);

        if (Directory.Exists(vm.VaultStoreDirectory))
        {
            var metadata = LoadVaultMetadataWithRecovery(vm.VaultStoreDirectory);
            WriteStubPointer(metadata);
        }

        vm.IsUnlocked = false;
        vm.UnlockedAtUtc = null;
        vm.ConflictWarning = Directory.Exists(vm.OriginalFolderPath)
            ? $"Warning: a folder already exists at {vm.OriginalFolderPath}; rename it before unlocking."
            : null;
        StatusMessage?.Invoke($"Locked '{vm.DisplayName}'.");
        return LockAttemptResult.Locked;
    }

    public void ForceLockAllVaults()
    {
        foreach (var vm in Vaults.Where(v => v.IsUnlocked).ToList())
        {
            try { TryLockVault(vm.VaultId, force: true, out _); }
            catch { }
        }
    }

    public async Task<bool> ChangePasswordAsync(string vaultId, SecureString currentPassword, SecureString newPassword)
    {
        byte[] curBytes = MemoryHardening.SecureStringToUtf8Bytes(currentPassword);
        byte[] newBytes = MemoryHardening.SecureStringToUtf8Bytes(newPassword);
        try { return await ChangePasswordAsync(vaultId, curBytes, newBytes); }
        finally
        {
            CryptographicOperations.ZeroMemory(curBytes);
            CryptographicOperations.ZeroMemory(newBytes);
        }
    }

    public async Task<bool> ChangePasswordAsync(string vaultId, byte[] currentPasswordUtf8, byte[] newPasswordUtf8)
    {
        var vm = Vaults.FirstOrDefault(v => v.VaultId == vaultId)
                 ?? throw new InvalidOperationException("Protected folder not found.");

        VaultMetadata metadata = null!;
        byte[]? masterKey = await Task.Run(() => UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, currentPasswordUtf8, allowUpgradeLegacyMac: true,
            msg => StatusMessage?.Invoke(msg), out metadata));
        if (masterKey == null)
            return false;

        try
        {
            await Task.Run(() =>
            {
                VaultCrypto.WrapMasterKey(newPasswordUtf8, masterKey, metadata);
                SaveVaultMetadataAtomic(vm.VaultStoreDirectory, metadata, masterKey, syncBackupToNewCommitted: true);
            });

            StatusMessage?.Invoke($"Password updated for '{vm.DisplayName}' (previous password revoked).");
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    public async Task<(bool Success, string? ArchivedBackupPath)> UnprotectVaultAsync(string vaultId, SecureString password)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { return await UnprotectVaultAsync(vaultId, pwBytes); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public async Task<(bool Success, string? ArchivedBackupPath)> UnprotectVaultAsync(string vaultId, byte[] passwordUtf8)
    {
        var vm = Vaults.FirstOrDefault(v => v.VaultId == vaultId)
                 ?? throw new InvalidOperationException("Protected folder not found.");

        if (vm.IsUnlocked)
        {
            var lockRes = TryLockVault(vaultId, force: false, out int handles);
            if (lockRes == LockAttemptResult.BlockedByOpenHandles)
                throw new IOException($"Cannot remove protection while {handles} file(s) are still open in '{vm.DisplayName}'. Close them first.");
        }

        VaultMetadata metadata = null!;
        byte[]? masterKey = await Task.Run(() => UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, passwordUtf8, allowUpgradeLegacyMac: false,
            msg => StatusMessage?.Invoke(msg), out metadata));
        if (masterKey == null)
            return (false, null);

        byte[] manifestKey = VaultCrypto.DeriveManifestKey(masterKey, vaultId);
        byte[] contentRootKey = VaultCrypto.DeriveContentRootKey(masterKey, vaultId);
        string stagingDir = vm.OriginalFolderPath + $".restoring_{Guid.NewGuid():N}";
        string stagingRootFull = Path.GetFullPath(stagingDir).TrimEnd('\\') + Path.DirectorySeparatorChar;
        string archiveDir = Path.Combine(_archivesRoot, $"{vm.DisplayName}_{vaultId}_{DateTime.UtcNow:yyyyMMddHHmmss}");

        try
        {
            await Task.Run(() =>
            {
                var manifest = VaultCrypto.LoadEncryptedManifest(
                    Path.Combine(vm.VaultStoreDirectory, "manifest.enc"),
                    manifestKey,
                    vaultId);
                VaultCrypto.EnforceMetadataPolicy(metadata, manifest);

                var replay = VaultGroupJournal.ReplayPendingIfAny(
                    vm.VaultStoreDirectory,
                    manifest,
                    manifestKey,
                    vaultId,
                    msg => StatusMessage?.Invoke(msg));
                if (replay.Rejected.Count > 0)
                    StatusMessage?.Invoke($"Rejected {replay.Rejected.Count} invalid group journal batch(es) during unprotect.");
                if (replay.AppliedWalPaths.Count > 0 || replay.HighestAppliedSeq > 0 || replay.AppliedBatchCount > 0)
                {
                    VaultCrypto.SaveEncryptedManifest(Path.Combine(vm.VaultStoreDirectory, "manifest.enc"), manifest, manifestKey, vaultId);
                    VaultGroupJournal.DeleteAppliedBatchFiles(vm.VaultStoreDirectory, replay.AppliedWalPaths);
                }

                Directory.CreateDirectory(stagingDir);

                foreach (var dirEntry in manifest.Entries.Values
                             .Where(e => e.IsDirectory && e.VirtualPath != "\\")
                             .OrderBy(e => e.VirtualPath.Length))
                {
                    Directory.CreateDirectory(ResolveSafeStagingPath(stagingDir, stagingRootFull, dirEntry.VirtualPath));
                }

                byte[] buf = new byte[ChunkedFileStore.PlaintextChunkSize];
                try
                {
                    foreach (var fileEntry in manifest.Entries.Values.Where(e => !e.IsDirectory))
                    {
                        string target = ResolveSafeStagingPath(stagingDir, stagingRootFull, fileEntry.VirtualPath);
                        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                        string blobPath = Path.Combine(vm.VaultStoreDirectory, "blobs", fileEntry.BlobId.ToString("N") + ".fvb");

                        using (var store = ChunkedFileStore.OpenExisting(blobPath, fileEntry.BlobId, contentRootKey, expectedManifestLength: null))
                        {
                            if (store.LogicalLength != fileEntry.PlaintextSize)
                            {
                                Trace.TraceInformation($"Unprotect reconciliation: '{fileEntry.VirtualPath}' index size ({fileEntry.PlaintextSize}) differed from authenticated FVB2 header ({store.LogicalLength}).");
                            }
                            using (var dest = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None))
                            {
                                long offset = 0;
                                while (offset < store.LogicalLength)
                                {
                                    int n = store.Read(offset, buf);
                                    if (n <= 0) break;
                                    dest.Write(buf, 0, n);
                                    offset += n;
                                }
                                dest.Flush(flushToDisk: true);
                            }
                        }

                        if (fileEntry.CreationTimeUtcFileTime > 0)
                            try { File.SetCreationTimeUtc(target, DateTime.FromFileTimeUtc(fileEntry.CreationTimeUtcFileTime)); } catch { }
                        if (fileEntry.LastWriteTimeUtcFileTime > 0)
                            try { File.SetLastWriteTimeUtc(target, DateTime.FromFileTimeUtc(fileEntry.LastWriteTimeUtcFileTime)); } catch { }
                        if (fileEntry.LastAccessTimeUtcFileTime > 0)
                            try { File.SetLastAccessTimeUtc(target, DateTime.FromFileTimeUtc(fileEntry.LastAccessTimeUtcFileTime)); } catch { }

                        FileAttributes restoredAttrs = (FileAttributes)fileEntry.FileAttributes
                            & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Archive);
                        if (restoredAttrs != 0)
                            File.SetAttributes(target, restoredAttrs);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(buf);
                }

                if (Directory.Exists(vm.OriginalFolderPath))
                    throw new IOException($"Destination folder '{vm.OriginalFolderPath}' already exists.");

                Directory.Move(stagingDir, vm.OriginalFolderPath);

                string stubPath = GetStubPath(vm.OriginalFolderPath);
                if (File.Exists(stubPath))
                    File.Delete(stubPath);

                Directory.Move(vm.VaultStoreDirectory, archiveDir);
            });
        }
        catch
        {
            try
            {
                if (Directory.Exists(stagingDir))
                    BestEffortDelete.DeleteDirectoryRecursive(stagingDir, bestEffortOverwriteForHdd: false);
            }
            catch { }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            CryptographicOperations.ZeroMemory(manifestKey);
            CryptographicOperations.ZeroMemory(contentRootKey);
        }

        Settings.RegisteredVaultIds.Remove(vaultId);
        SaveSettings();
        Vaults.Remove(vm);
        RefreshArchives();
        StatusMessage?.Invoke($"Restored '{vm.DisplayName}'. Encrypted backup archived at {archiveDir}.");
        return (true, archiveDir);
    }

    public static string ResolveSafeStagingPath(string stagingDir, string stagingRootFullWithSep, string virtualPath)
    {
        if (!EncryptedVaultFileSystem.TryNormalizePath(virtualPath, out string normalized))
            throw new CryptographicException($"Invalid path segment detected in manifest: '{virtualPath}'.");

        string combined = Path.GetFullPath(Path.Combine(stagingDir, normalized.TrimStart('\\')));
        if (!combined.StartsWith(stagingRootFullWithSep, StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException($"Path traversal blocked during restore: '{virtualPath}'.");
        return combined;
    }

    public void UpdateAutoLockMinutes(int minutes)
    {
        Settings.AutoLockMinutes = Math.Max(0, minutes);
        SaveSettings();
    }

    private void CheckAutoLock(TimeSpan systemIdle)
    {
        int timeoutMin = Settings.AutoLockMinutes;
        if (timeoutMin <= 0) return;

        TimeSpan threshold = TimeSpan.FromMinutes(timeoutMin);
        foreach (string id in _mountManager.GetMountedVaultIds())
        {
            DateTime? lastIo = _mountManager.GetLastActivityUtc(id);
            TimeSpan fsIdle = lastIo.HasValue ? DateTime.UtcNow - lastIo.Value : TimeSpan.Zero;

            if (systemIdle >= threshold && fsIdle >= threshold)
            {
                System.Windows.Application.Current?.Dispatcher.Invoke(() =>
                {
                    var result = TryLockVault(id, force: false, out int handles);
                    if (result == LockAttemptResult.BlockedByOpenHandles)
                    {
                        var vm = Vaults.FirstOrDefault(v => v.VaultId == id);
                        StatusMessage?.Invoke(
                            $"Auto-lock paused for '{vm?.DisplayName}': {handles} file(s) still open. Close them to auto-lock.");
                    }
                    else if (result == LockAttemptResult.Locked)
                    {
                        StatusMessage?.Invoke($"Auto-locked folder after {timeoutMin} minutes of inactivity.");
                    }
                });
            }
        }
    }

    private void LoadRegisteredVaults()
    {
        Vaults.Clear();
        foreach (string vaultId in Settings.RegisteredVaultIds.ToList())
        {
            string dir = GetVaultStoreDir(vaultId);
            if (!Directory.Exists(dir)) continue;

            try
            {
                var meta = LoadVaultMetadataWithRecoveryOrPeek(dir);
                bool hasConflict = !_mountManager.IsMounted(meta.VaultId) && Directory.Exists(meta.OriginalFolderPath);
                string? conflictWarning = hasConflict
                    ? $"Warning: a folder already exists at {meta.OriginalFolderPath}; rename it before unlocking."
                    : null;

                if (conflictWarning != null && !StartupWarnings.Contains(conflictWarning))
                    StartupWarnings.Add(conflictWarning);

                Vaults.Add(new VaultViewModel
                {
                    VaultId = meta.VaultId,
                    DisplayName = meta.DisplayName,
                    OriginalFolderPath = meta.OriginalFolderPath,
                    VaultStoreDirectory = dir,
                    CreatedUtc = meta.CreatedUtc,
                    IsUnlocked = _mountManager.IsMounted(meta.VaultId),
                    ConflictWarning = conflictWarning
                });
            }
            catch { }
        }
    }

    public void RefreshArchives()
    {
        ArchivedVaults.Clear();
        if (!Directory.Exists(_archivesRoot)) return;

        foreach (string dir in Directory.EnumerateDirectories(_archivesRoot).OrderBy(d => d, StringComparer.OrdinalIgnoreCase))
        {
            string dirName = Path.GetFileName(dir);
            try
            {
                var meta = LoadVaultMetadataWithRecovery(dir);
                ArchivedVaults.Add(new ArchivedVaultItem
                {
                    ArchiveDirectoryName = dirName,
                    ArchivePath = dir,
                    VaultId = meta.VaultId,
                    DisplayName = string.IsNullOrWhiteSpace(meta.DisplayName) ? dirName : meta.DisplayName,
                    OriginalFolderPath = meta.OriginalFolderPath,
                    HasValidMetadata = true
                });
            }
            catch
            {
                ArchivedVaults.Add(new ArchivedVaultItem
                {
                    ArchiveDirectoryName = dirName,
                    ArchivePath = dir,
                    DisplayName = dirName,
                    HasValidMetadata = false
                });
            }
        }
    }

    public VaultViewModel RestoreArchivedVault(ArchivedVaultItem item)
    {
        if (!item.HasValidMetadata || !Directory.Exists(item.ArchivePath))
            throw new InvalidOperationException("Selected archive does not have a valid vault.meta file.");

        var meta = LoadVaultMetadataWithRecovery(item.ArchivePath);
        string targetStoreDir = GetVaultStoreDir(meta.VaultId);
        if (Directory.Exists(targetStoreDir) ||
            Vaults.Any(v => v.VaultId.Equals(meta.VaultId, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException($"A vault with ID '{meta.VaultId}' is already in the list.");
        }

        Directory.Move(item.ArchivePath, targetStoreDir);

        if (!Settings.RegisteredVaultIds.Contains(meta.VaultId, StringComparer.OrdinalIgnoreCase))
        {
            Settings.RegisteredVaultIds.Add(meta.VaultId);
            SaveSettings();
        }

        if (!Directory.Exists(meta.OriginalFolderPath))
        {
            string stubPath = GetStubPath(meta.OriginalFolderPath);
            if (!File.Exists(stubPath))
                WriteStubPointer(meta);
        }

        RefreshArchives();
        LoadRegisteredVaults();

        var restored = Vaults.First(v => v.VaultId.Equals(meta.VaultId, StringComparison.OrdinalIgnoreCase));
        StatusMessage?.Invoke(Directory.Exists(meta.OriginalFolderPath)
            ? $"Restored '{meta.DisplayName}' to list (warning: a folder already exists at {meta.OriginalFolderPath}; rename it before unlocking)."
            : $"Restored '{meta.DisplayName}' to list.");
        return restored;
    }

    private void WriteStubPointer(VaultMetadata metadata)
    {
        string stubPath = GetStubPath(metadata.OriginalFolderPath);
        string? parentDir = Path.GetDirectoryName(stubPath);
        if (!string.IsNullOrEmpty(parentDir) && Directory.Exists(parentDir))
        {
            var stub = new VaultStubPointer
            {
                StubVersion = 2,
                VaultId = metadata.VaultId,
                DisplayName = metadata.DisplayName,
                OriginalFolderPath = metadata.OriginalFolderPath
            };
            WriteAllBytesFlushed(stubPath, JsonSerializer.SerializeToUtf8Bytes(stub, JsonOpts));
        }
    }

    public static byte[]? UnwrapAndVerifyVaultMetadata(
        string vaultStoreDir,
        byte[] passwordUtf8,
        bool allowUpgradeLegacyMac,
        Action<string>? notify,
        out VaultMetadata metadata,
        bool useBackupManifestForPolicy = false)
    {
        string primary = Path.Combine(vaultStoreDir, "vault.meta");
        string backup = Path.Combine(vaultStoreDir, "vault.meta.bak");

        byte[]? rawPrimary = null;
        Exception? primaryError = null;
        bool primaryBlockedFromFallback = false;
        int primaryFormatVersion = 0;
        if (File.Exists(primary))
        {
            try
            {
                rawPrimary = File.ReadAllBytes(primary);
                if (VaultCrypto.IsMissingMacForAuthenticatedVersion(rawPrimary))
                {
                    primaryBlockedFromFallback = true;
                    throw new CryptographicException(
                        $"Vault metadata is damaged or tampered: FormatVersion {VaultCrypto.AuthenticatedFormatVersion} requires MetadataMacBase64.");
                }

                byte[]? mk = VaultCrypto.TryUnwrapAndAuthenticateMetadata(
                    passwordUtf8, rawPrimary, out VaultMetadata candidateMeta, out bool needsLegacyMac);
                primaryFormatVersion = candidateMeta.FormatVersion;
                if (mk != null)
                {
                    try
                    {
                        ValidateAndOptionallyUpgradeMetadata(
                            vaultStoreDir,
                            passwordUtf8,
                            mk,
                            candidateMeta,
                            needsLegacyMac,
                            allowUpgradeLegacyMac,
                            useBackupManifestForPolicy,
                            notify);
                        metadata = candidateMeta;
                        return mk;
                    }
                    catch (ManifestRecoveryRequiredException)
                    {
                        CryptographicOperations.ZeroMemory(mk);
                        throw;
                    }
                    catch
                    {
                        CryptographicOperations.ZeroMemory(mk);
                        // Primary metadata unwrapped the master key cleanly but failed manifest downgrade policy;
                        // refuse .bak fallback so a swapped pre-upgrade vault.meta cannot unlock via .bak.
                        if (needsLegacyMac)
                            primaryBlockedFromFallback = true;
                        throw;
                    }
                }
            }
            catch (ManifestRecoveryRequiredException)
            {
                throw;
            }
            catch (Exception ex)
            {
                primaryError = ex;
            }
        }
        else
        {
            primaryError = new FileNotFoundException("Primary vault.meta is missing.", primary);
        }

        if (!primaryBlockedFromFallback && File.Exists(backup))
        {
            byte[] rawBackup = File.ReadAllBytes(backup);
            bool backupIdentical = rawPrimary != null && rawBackup.AsSpan().SequenceEqual(rawPrimary);
            if (!backupIdentical || primaryError != null)
            {
                try
                {
                    if (VaultCrypto.IsMissingMacForAuthenticatedVersion(rawBackup))
                    {
                        throw new CryptographicException(
                            $"Vault metadata backup is damaged or tampered: FormatVersion {VaultCrypto.AuthenticatedFormatVersion} requires MetadataMacBase64.");
                    }

                    byte[]? mkBak = VaultCrypto.TryUnwrapAndAuthenticateMetadata(
                        passwordUtf8, rawBackup, out VaultMetadata bakMeta, out bool bakLegacyMac);
                    if (mkBak != null)
                    {
                        if (primaryFormatVersion > bakMeta.FormatVersion)
                        {
                            CryptographicOperations.ZeroMemory(mkBak);
                            throw new CryptographicException(
                                $"Vault metadata backup cannot downgrade FormatVersion {primaryFormatVersion} to {bakMeta.FormatVersion}.");
                        }

                        try
                        {
                            // Enforce manifest anti-downgrade policy BEFORE touching primary or backup on disk.
                            ValidateAndOptionallyUpgradeMetadata(
                                vaultStoreDir,
                                passwordUtf8,
                                mkBak,
                                bakMeta,
                                needsLegacyUpgrade: false,
                                allowUpgradeLegacyMac: false,
                                useBackupManifestForPolicy: useBackupManifestForPolicy,
                                notify: null);
                        }
                        catch
                        {
                            CryptographicOperations.ZeroMemory(mkBak);
                            throw;
                        }

                        PreserveDamagedMetadataIfPresent(primary);
                        if (bakLegacyMac && allowUpgradeLegacyMac)
                        {
                            try
                            {
                                ValidateAndOptionallyUpgradeMetadata(
                                    vaultStoreDir,
                                    passwordUtf8,
                                    mkBak,
                                    bakMeta,
                                    needsLegacyUpgrade: true,
                                    allowUpgradeLegacyMac: true,
                                    useBackupManifestForPolicy: useBackupManifestForPolicy,
                                    notify: notify);
                            }
                            catch
                            {
                                CryptographicOperations.ZeroMemory(mkBak);
                                throw;
                            }
                        }
                        else
                        {
                            WriteAllBytesFlushed(primary + ".tmp", rawBackup);
                            File.Move(primary + ".tmp", primary, overwrite: true);
                        }

                        string reason = primaryError != null
                            ? $"Primary vault.meta was damaged or tampered ({primaryError.Message})"
                            : "Primary vault.meta failed verification";
                        notify?.Invoke($"{reason}; restored verified vault.meta.bak (damaged copy preserved).");
                        metadata = bakMeta;
                        return mkBak;
                    }
                }
                catch (ManifestRecoveryRequiredException)
                {
                    throw;
                }
                catch (Exception bakEx)
                {
                    if (primaryError != null)
                        throw new CryptographicException($"Vault metadata and backup are damaged or tampered: {primaryError.Message}", primaryError);
                    throw new CryptographicException($"Vault metadata backup is damaged or tampered: {bakEx.Message}", bakEx);
                }
            }
        }

        if (primaryError != null)
            throw new CryptographicException($"Vault metadata is damaged or tampered: {primaryError.Message}", primaryError);

        metadata = rawPrimary != null
            ? VaultCrypto.ParseVaultMetadataStrict(rawPrimary)
            : new VaultMetadata();
        return null;
    }

    private static void ValidateAndOptionallyUpgradeMetadata(
        string vaultStoreDir,
        byte[] passwordUtf8,
        byte[] masterKey,
        VaultMetadata meta,
        bool needsLegacyUpgrade,
        bool allowUpgradeLegacyMac,
        bool useBackupManifestForPolicy,
        Action<string>? notify)
    {
        byte[] manifestKey = VaultCrypto.DeriveManifestKey(masterKey, meta.VaultId);
        try
        {
            string manifestPath = Path.Combine(vaultStoreDir, "manifest.enc");
            VaultManifest? manifest = null;
            if (useBackupManifestForPolicy)
            {
                string bakManifestPath = manifestPath + ".bak";
                if (File.Exists(bakManifestPath))
                    manifest = VaultCrypto.LoadEncryptedManifestExactFile(bakManifestPath, manifestKey, meta.VaultId);
            }
            else if (File.Exists(manifestPath) || File.Exists(manifestPath + ".bak"))
            {
                manifest = VaultCrypto.LoadEncryptedManifest(manifestPath, manifestKey, meta.VaultId);
            }

            if (manifest != null)
                VaultCrypto.EnforceMetadataPolicy(meta, manifest);

            if (allowUpgradeLegacyMac &&
                (needsLegacyUpgrade || (manifest != null && !VaultCrypto.RequiresUpgradedMetadata(manifest))))
            {
                UpgradeMetadataAndManifestToCurrent(
                    vaultStoreDir,
                    passwordUtf8,
                    masterKey,
                    manifestKey,
                    meta,
                    manifest,
                    updateManifest: !useBackupManifestForPolicy,
                    notify);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestKey);
        }
    }

    private static void UpgradeMetadataAndManifestToCurrent(
        string vaultStoreDir,
        byte[] passwordUtf8,
        byte[] masterKey,
        byte[] manifestKey,
        VaultMetadata meta,
        VaultManifest? manifest,
        bool updateManifest,
        Action<string>? notify)
    {
        bool upgradedMeta = false;
        if (meta.FormatVersion < VaultCrypto.AuthenticatedFormatVersion ||
            string.IsNullOrEmpty(meta.MetadataMacBase64))
        {
            meta.FormatVersion = VaultCrypto.AuthenticatedFormatVersion;
            VaultCrypto.WrapMasterKey(passwordUtf8, masterKey, meta);
            SaveVaultMetadataAtomic(vaultStoreDir, meta, masterKey, syncBackupToNewCommitted: true);
            upgradedMeta = true;
        }

        if (updateManifest && manifest != null && !VaultCrypto.RequiresUpgradedMetadata(manifest))
        {
            manifest.MetadataMacRequired = true;
            manifest.MinMetadataFormatVersion = VaultCrypto.AuthenticatedFormatVersion;
            VaultCrypto.SaveEncryptedManifest(Path.Combine(vaultStoreDir, "manifest.enc"), manifest, manifestKey, meta.VaultId);
        }

        if (upgradedMeta)
        {
            notify?.Invoke(
                $"Security upgrade: upgraded '{meta.DisplayName}' to FormatVersion {VaultCrypto.AuthenticatedFormatVersion} with tamper-detection MAC.");
        }
    }

    private static void PreserveDamagedMetadataIfPresent(string primaryPath)
    {
        if (!File.Exists(primaryPath))
            return;
        try
        {
            string damagedPath = primaryPath + $".damaged-{DateTime.UtcNow:yyyyMMddHHmmssfff}";
            if (File.Exists(damagedPath))
                damagedPath = primaryPath + $".damaged-{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid():N}";
            File.Move(primaryPath, damagedPath, overwrite: false);
        }
        catch { }
    }

    public static VaultMetadata LoadVaultMetadataWithRecovery(string vaultStoreDir)
    {
        string primary = Path.Combine(vaultStoreDir, "vault.meta");
        string backup = Path.Combine(vaultStoreDir, "vault.meta.bak");

        byte[]? rawPrimary = File.Exists(primary) ? File.ReadAllBytes(primary) : null;
        if (VaultCrypto.IsMissingMacForAuthenticatedVersion(rawPrimary))
        {
            throw new CryptographicException(
                $"Vault metadata is damaged or tampered: FormatVersion {VaultCrypto.AuthenticatedFormatVersion} requires MetadataMacBase64.");
        }

        Exception? lastError = null;
        if (rawPrimary != null)
        {
            if (TryLoadMetadataBytes(rawPrimary, out var meta, out var priEx))
                return meta!;
            lastError = priEx;
        }

        if (File.Exists(backup))
        {
            byte[] rawBackup = File.ReadAllBytes(backup);
            if (TryLoadMetadataBytes(rawBackup, out var recovered, out var bakEx))
                return recovered!;
            lastError = bakEx ?? lastError;
        }

        if (lastError != null)
        {
            throw new InvalidDataException(
                $"Invalid vault metadata in '{vaultStoreDir}': {lastError.Message}",
                lastError);
        }

        throw new InvalidDataException($"Both vault.meta and vault.meta.bak are missing or corrupted in '{vaultStoreDir}'.");
    }

    private static VaultMetadata LoadVaultMetadataWithRecoveryOrPeek(string vaultStoreDir)
    {
        try
        {
            return LoadVaultMetadataWithRecovery(vaultStoreDir);
        }
        catch (CryptographicException)
        {
            // Keep registered vault visible in UI list when primary is a MAC-stripped v3 file
            // so unlock runs and explicitly rejects it without modifying disk.
            string backup = Path.Combine(vaultStoreDir, "vault.meta.bak");
            if (TryLoadMetadataFile(backup, out var bakMeta))
                return bakMeta!;

            string primary = Path.Combine(vaultStoreDir, "vault.meta");
            if (File.Exists(primary))
            {
                var peek = JsonSerializer.Deserialize<VaultMetadata>(File.ReadAllBytes(primary));
                if (peek != null && !string.IsNullOrWhiteSpace(peek.VaultId))
                    return peek;
            }
            throw;
        }
    }

    private static bool TryLoadMetadataFile(string path, out VaultMetadata? meta)
    {
        meta = null;
        if (!File.Exists(path)) return false;
        return TryLoadMetadataBytes(File.ReadAllBytes(path), out meta, out _);
    }

    private static bool TryLoadMetadataBytes(byte[] bytes, out VaultMetadata? meta, out Exception? error)
    {
        meta = null;
        error = null;
        if (bytes == null || bytes.Length == 0)
        {
            error = new InvalidDataException("Metadata file is empty.");
            return false;
        }
        try
        {
            meta = VaultCrypto.ParseVaultMetadataStrict(bytes);
            return true;
        }
        catch (Exception ex)
        {
            error = ex;
            return false;
        }
    }

    public static void SaveVaultMetadataAtomic(string vaultStoreDir, VaultMetadata metadata, bool syncBackupToNewCommitted = true)
        => SaveVaultMetadataAtomic(vaultStoreDir, metadata, masterKey: null, syncBackupToNewCommitted);

    public static void SaveVaultMetadataAtomic(
        string vaultStoreDir,
        VaultMetadata metadata,
        byte[]? masterKey,
        bool syncBackupToNewCommitted = true)
    {
        string primary = Path.Combine(vaultStoreDir, "vault.meta");
        string tmp = Path.Combine(vaultStoreDir, "vault.meta.tmp");
        string backup = Path.Combine(vaultStoreDir, "vault.meta.bak");

        byte[] payload = masterKey != null
            ? VaultCrypto.SerializeAuthenticatedMetadata(metadata, masterKey, JsonOpts)
            : SerializePreservingExistingMacBytes(primary, metadata);
        WriteAllBytesFlushed(tmp, payload);

        if (File.Exists(primary) && TryLoadMetadataFile(primary, out _))
            WriteAllBytesFlushed(backup, File.ReadAllBytes(primary));

        File.Move(tmp, primary, overwrite: true);

        if (syncBackupToNewCommitted && TryLoadMetadataFile(primary, out _))
        {
            string bakTmp = backup + ".tmp";
            WriteAllBytesFlushed(bakTmp, payload);
            File.Move(bakTmp, backup, overwrite: true);
        }
    }

    private static byte[] SerializePreservingExistingMacBytes(string primaryPath, VaultMetadata metadata)
    {
        if (File.Exists(primaryPath) && !string.IsNullOrEmpty(metadata.MetadataMacBase64))
        {
            try
            {
                byte[] existingRaw = File.ReadAllBytes(primaryPath);
                VaultMetadata existingMeta = VaultCrypto.ParseVaultMetadataStrict(existingRaw);
                if (existingMeta.FormatVersion == metadata.FormatVersion &&
                    string.Equals(existingMeta.MetadataMacBase64, metadata.MetadataMacBase64, StringComparison.Ordinal) &&
                    string.Equals(existingMeta.VaultId, metadata.VaultId, StringComparison.Ordinal) &&
                    string.Equals(existingMeta.OriginalFolderPath, metadata.OriginalFolderPath, StringComparison.Ordinal) &&
                    string.Equals(existingMeta.DisplayName, metadata.DisplayName, StringComparison.Ordinal) &&
                    string.Equals(existingMeta.WrappedMasterKeyBase64, metadata.WrappedMasterKeyBase64, StringComparison.Ordinal))
                {
                    return existingRaw;
                }
            }
            catch { }
        }

        if (metadata.FormatVersion >= VaultCrypto.AuthenticatedFormatVersion)
            throw new InvalidOperationException("Master key is required to sign FormatVersion 3 vault metadata.");

        return JsonSerializer.SerializeToUtf8Bytes(metadata, JsonOpts);
    }

    private static void WriteAllBytesFlushed(string path, byte[] bytes)
    {
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        fs.Write(bytes, 0, bytes.Length);
        fs.Flush(flushToDisk: true);
    }

    private AppSettings LoadSettings()
    {
        if (!File.Exists(_settingsPath)) return new AppSettings();
        try
        {
            string raw = File.ReadAllText(_settingsPath);
            if (string.IsNullOrWhiteSpace(raw))
                throw new InvalidDataException("settings.json is empty.");
            var parsed = JsonSerializer.Deserialize<AppSettings>(raw);
            if (parsed == null)
                throw new InvalidDataException("settings.json deserialized to null.");
            parsed.RegisteredVaultIds ??= new List<string>();
            return parsed;
        }
        catch
        {
            _settingsCorruptedOnStartup = true;
            try
            {
                string corruptPath = Path.Combine(
                    _appDataRoot,
                    $"settings.corrupt-{DateTime.UtcNow:yyyyMMddHHmmssfff}.json");
                if (File.Exists(corruptPath))
                    corruptPath = Path.Combine(
                        _appDataRoot,
                        $"settings.corrupt-{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid():N}.json");
                File.Move(_settingsPath, corruptPath, overwrite: false);
            }
            catch { }
            return new AppSettings();
        }
    }

    private void SaveSettings()
    {
        string tmp = _settingsPath + ".tmp";
        WriteAllBytesFlushed(tmp, JsonSerializer.SerializeToUtf8Bytes(Settings, JsonOpts));
        File.Move(tmp, _settingsPath, overwrite: true);
    }

    public static void OpenFolderInExplorer(string path)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{path}\"",
                UseShellExecute = true
            });
        }
        catch { }
    }

    public void Dispose()
    {
        try { _inactivityMonitor?.Dispose(); } catch { }
        try { ForceLockAllVaults(); } catch { }
        finally
        {
            try { _mountManager.Dispose(); } catch { }
        }
    }
}

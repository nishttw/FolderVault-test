using System.Security.Cryptography;
using System.Text;
using FolderVault.Crypto;
using FolderVault.FileSystem;
using FolderVault.Models;
using FolderVault.Services;
using Xunit;

namespace FolderVault.Tests;

public sealed class VaultIntegrationTests : IDisposable
{
    private readonly string _sandboxRoot;
    private readonly string _appDataRoot;

    public VaultIntegrationTests()
    {
        _sandboxRoot = Path.Combine(Path.GetTempPath(), "FolderVaultV24IntTests_" + Guid.NewGuid().ToString("N"));
        _appDataRoot = Path.Combine(_sandboxRoot, "AppData");
        Directory.CreateDirectory(_sandboxRoot);
        Directory.CreateDirectory(_appDataRoot);
    }

    private async Task<(string TargetFolder, string StagedFolder, string VaultId, string VaultStoreDir)>
        SimulateSettingsCommittedCrashAsync(string folderName, string fileContent, byte[] password)
    {
        string targetFolder = Path.Combine(_sandboxRoot, folderName);
        Directory.CreateDirectory(targetFolder);
        File.WriteAllText(Path.Combine(targetFolder, "important.txt"), fileContent);

        using (var m = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot }))
        {
            await Assert.ThrowsAsync<SimulatedPowerLossException>(async () =>
                await m.ProtectFolderAsync(
                    targetFolder,
                    password,
                    simulatePowerLossAfterPhase: ProtectionTransactionPhase.SettingsCommitted));
        }

        string stagedFolder = Directory.GetDirectories(_sandboxRoot, $"{folderName}.fv_pending_delete_*").Single();
        string vaultId = stagedFolder.Split(".fv_pending_delete_").Last();
        string vaultStoreDir = Path.Combine(_appDataRoot, "Vaults", vaultId);
        return (targetFolder, stagedFolder, vaultId, vaultStoreDir);
    }

    [Fact]
    public async Task StartupRecovery_NeverDeletesStagedPlaintextWithoutFullCryptographicVerification()
    {
        // v2.4 Issue #1 core invariant: startup alone MUST NOT delete StagedDeletePath!
        byte[] pw = Encoding.UTF8.GetBytes("PostCommit#2026");
        var (targetFolder, stagedFolder, vaultId, _) = await SimulateSettingsCommittedCrashAsync("NoAutoDelete", "Keep me safe", pw);

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });

        // Staged plaintext MUST still exist on disk until user enters password & full crypto verification passes!
        Assert.True(Directory.Exists(stagedFolder));
        Assert.Equal("Keep me safe", File.ReadAllText(Path.Combine(stagedFolder, "important.txt")));
        var pending = Assert.Single(afterRestart.PendingRecoveries);
        Assert.Equal(PendingRecoveryKind.PendingPostCommitVerification, pending.Kind);
        Assert.Equal(vaultId, pending.VaultId);

        // Wrong password MUST NOT delete staged plaintext
        Assert.False(await afterRestart.CompletePendingPostCommitRecoveryAsync(pending, Encoding.UTF8.GetBytes("WrongPass#999")));
        Assert.True(Directory.Exists(stagedFolder));
    }

    [Fact]
    public async Task SettingsCommitted_ValidVaultWithPassword_VerifiesAllChunksAndDeletesStagedPlaintext()
    {
        byte[] pw = Encoding.UTF8.GetBytes("ValidRecovery#2026");
        var (targetFolder, stagedFolder, _, _) = await SimulateSettingsCommittedCrashAsync("ValidPostCommit", "Verified payload", pw);

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });
        var pending = Assert.Single(afterRestart.PendingRecoveries);

        // Correct password passes full cryptographic verification -> deletes staged plaintext & cleans up journal
        Assert.True(await afterRestart.CompletePendingPostCommitRecoveryAsync(pending, pw));
        Assert.False(Directory.Exists(stagedFolder));
        Assert.Empty(afterRestart.PendingRecoveries);
        Assert.Single(afterRestart.Vaults);

        // Unprotect confirms decrypted content matches original
        var (ok, _) = await afterRestart.UnprotectVaultAsync(afterRestart.Vaults[0].VaultId, pw);
        Assert.True(ok);
        Assert.Equal("Verified payload", File.ReadAllText(Path.Combine(targetFolder, "important.txt")));
    }

    [Fact]
    public async Task SettingsCommitted_CorruptedManifest_PreservesStagedPlaintextAndFailsVerification()
    {
        byte[] pw = Encoding.UTF8.GetBytes("CorruptManifest#2026");
        var (targetFolder, stagedFolder, _, vaultStoreDir) = await SimulateSettingsCommittedCrashAsync("CorruptManifest", "Original data", pw);

        // Corrupt manifest.enc (and remove .bak if present) with >32 bytes of garbage (would have fooled v2.3!)
        File.WriteAllBytes(Path.Combine(vaultStoreDir, "manifest.enc"), RandomNumberGenerator.GetBytes(128));
        string bak = Path.Combine(vaultStoreDir, "manifest.enc.bak");
        if (File.Exists(bak)) File.Delete(bak);

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });
        var pending = Assert.Single(afterRestart.PendingRecoveries);

        await Assert.ThrowsAnyAsync<CryptographicException>(async () =>
            await afterRestart.CompletePendingPostCommitRecoveryAsync(pending, pw));

        // Staged plaintext MUST remain intact and restorable!
        Assert.True(Directory.Exists(stagedFolder));
        Assert.Equal("Original data", File.ReadAllText(Path.Combine(stagedFolder, "important.txt")));

        afterRestart.RestoreStagedFolderFromRecovery(pending);
        Assert.True(Directory.Exists(targetFolder));
        Assert.Equal("Original data", File.ReadAllText(Path.Combine(targetFolder, "important.txt")));
    }

    [Fact]
    public async Task SettingsCommitted_TamperedEncryptedBlob_PreservesStagedPlaintextAndFailsVerification()
    {
        byte[] pw = Encoding.UTF8.GetBytes("TamperedBlob#2026");
        var (_, stagedFolder, _, vaultStoreDir) = await SimulateSettingsCommittedCrashAsync("TamperedBlob", "Must survive blob tamper", pw);

        // Flip 1 bit in the encrypted .fvb blob payload
        string blob = Directory.GetFiles(Path.Combine(vaultStoreDir, "blobs"), "*.fvb").Single();
        byte[] raw = File.ReadAllBytes(blob);
        raw[^1] ^= 0x01;
        File.WriteAllBytes(blob, raw);

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });
        var pending = Assert.Single(afterRestart.PendingRecoveries);

        await Assert.ThrowsAnyAsync<CryptographicException>(async () =>
            await afterRestart.CompletePendingPostCommitRecoveryAsync(pending, pw));

        Assert.True(Directory.Exists(stagedFolder));
        Assert.Equal("Must survive blob tamper", File.ReadAllText(Path.Combine(stagedFolder, "important.txt")));
    }

    [Fact]
    public async Task SettingsCommitted_InvalidVaultMetadata_PreservesStagedPlaintextAndFailsVerification()
    {
        byte[] pw = Encoding.UTF8.GetBytes("InvalidMeta#2026");
        var (_, stagedFolder, _, vaultStoreDir) = await SimulateSettingsCommittedCrashAsync("InvalidMeta", "Must survive meta corruption", pw);

        File.WriteAllText(Path.Combine(vaultStoreDir, "vault.meta"), "{ broken json");
        string bak = Path.Combine(vaultStoreDir, "vault.meta.bak");
        if (File.Exists(bak)) File.WriteAllText(bak, "{ broken json");

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });
        var pending = Assert.Single(afterRestart.PendingRecoveries);

        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await afterRestart.CompletePendingPostCommitRecoveryAsync(pending, pw));

        Assert.True(Directory.Exists(stagedFolder));
        Assert.Equal("Must survive meta corruption", File.ReadAllText(Path.Combine(stagedFolder, "important.txt")));
    }

    [Fact]
    public async Task SettingsCommitted_MissingManifestAndBackup_PreservesStagedPlaintextAndFailsVerification()
    {
        byte[] pw = Encoding.UTF8.GetBytes("MissingManifest#2026");
        var (_, stagedFolder, _, vaultStoreDir) = await SimulateSettingsCommittedCrashAsync("MissingManifest", "Must survive missing manifest", pw);

        string m = Path.Combine(vaultStoreDir, "manifest.enc");
        string mb = m + ".bak";
        if (File.Exists(m)) File.Delete(m);
        if (File.Exists(mb)) File.Delete(mb);

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });
        var pending = Assert.Single(afterRestart.PendingRecoveries);

        await Assert.ThrowsAsync<FileNotFoundException>(async () =>
            await afterRestart.CompletePendingPostCommitRecoveryAsync(pending, pw));

        Assert.True(Directory.Exists(stagedFolder));
        Assert.Equal("Must survive missing manifest", File.ReadAllText(Path.Combine(stagedFolder, "important.txt")));
    }

    [Fact]
    public async Task CorruptedTransactionJournal_TruncatedFile_IsQuarantinedNotDeleted_AndDetectsStagedFolder()
    {
        // v2.4 Issue #2: truncated .ptxn.json MUST be quarantined (never deleted) and matching staged dir detected
        byte[] pw = Encoding.UTF8.GetBytes("TruncatedTxn#2026");
        var (_, stagedFolder, vaultId, _) = await SimulateSettingsCommittedCrashAsync("TruncatedTxn", "Saved by quarantine", pw);

        string txnPath = Path.Combine(_appDataRoot, "Transactions", vaultId + ".ptxn.json");
        File.WriteAllBytes(txnPath, Encoding.UTF8.GetBytes("{\"VaultId\":\"trunc")); // Truncated mid-write

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });

        var pending = Assert.Single(afterRestart.PendingRecoveries);
        Assert.Equal(PendingRecoveryKind.CorruptedTransactionJournal, pending.Kind);
        Assert.True(File.Exists(pending.QuarantinedJournalPath)); // Preserved in RecoveryQuarantine\!
        Assert.True(pending.StagedDeleteExists);
        Assert.Equal(stagedFolder, pending.StagedDeletePath);
        Assert.True(pending.VaultStoreExists);
        // Staged folder MUST NOT be auto-deleted!
        Assert.True(Directory.Exists(stagedFolder));
        Assert.Equal("Saved by quarantine", File.ReadAllText(Path.Combine(stagedFolder, "important.txt")));
    }

    [Fact]
    public async Task CorruptedTransactionJournal_MalformedJson_IsQuarantinedNotDeleted_AndRestoresStagedPlaintextSafely()
    {
        // v2.4 Issue #2: malformed JSON journal quarantined + safe staged plaintext restore workflow
        byte[] pw = Encoding.UTF8.GetBytes("MalformedTxn#2026");
        var (targetFolder, stagedFolder, vaultId, _) = await SimulateSettingsCommittedCrashAsync("MalformedTxn", "Restored cleanly", pw);

        string txnPath = Path.Combine(_appDataRoot, "Transactions", vaultId + ".ptxn.json");
        File.WriteAllText(txnPath, "NOT_VALID_JSON_AT_ALL!!!");

        using var afterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });

        var pending = Assert.Single(afterRestart.PendingRecoveries);
        Assert.Equal(PendingRecoveryKind.CorruptedTransactionJournal, pending.Kind);
        Assert.True(File.Exists(pending.QuarantinedJournalPath));
        Assert.Equal("NOT_VALID_JSON_AT_ALL!!!", File.ReadAllText(pending.QuarantinedJournalPath));
        Assert.True(pending.StagedDeleteExists);
        Assert.False(pending.OriginalFolderExists);

        // User chooses safe restore -> moves staged folder back to original path without destroying encrypted backup
        afterRestart.RestoreStagedFolderFromRecovery(pending);
        Assert.True(Directory.Exists(targetFolder));
        Assert.Equal("Restored cleanly", File.ReadAllText(Path.Combine(targetFolder, "important.txt")));
        Assert.False(Directory.Exists(stagedFolder));
    }

    [Theory]
    [InlineData(ProtectionTransactionPhase.Encrypting)]
    [InlineData(ProtectionTransactionPhase.Verified)]
    [InlineData(ProtectionTransactionPhase.RenamedToStage)]
    [InlineData(ProtectionTransactionPhase.LauncherWritten)]
    public async Task ProtectFolder_PowerLossBeforeSettingsCommit_RollsBackCleanlyOnRestart(ProtectionTransactionPhase crashPhase)
    {
        string targetFolder = Path.Combine(_sandboxRoot, $"PreCommit_{crashPhase}");
        Directory.CreateDirectory(targetFolder);
        string docPath = Path.Combine(targetFolder, "record.txt");
        File.WriteAllText(docPath, $"Critical data for {crashPhase}");

        byte[] pw = Encoding.UTF8.GetBytes("CrashTest#2026");

        using (var managerBeforeCrash = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot }))
        {
            await Assert.ThrowsAsync<SimulatedPowerLossException>(async () =>
                await managerBeforeCrash.ProtectFolderAsync(targetFolder, pw, simulatePowerLossAfterPhase: crashPhase));
        }

        using var managerAfterRestart = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });

        Assert.True(Directory.Exists(targetFolder));
        Assert.Equal($"Critical data for {crashPhase}", File.ReadAllText(docPath));
        Assert.False(File.Exists(managerAfterRestart.GetStubPath(targetFolder)));
        Assert.Empty(managerAfterRestart.Vaults);
    }

    [Fact]
    public async Task PasswordRotation_RevokesOldPasswordAcrossPrimaryAndBackup()
    {
        string targetFolder = Path.Combine(_sandboxRoot, "RevocationTest");
        Directory.CreateDirectory(targetFolder);
        File.WriteAllText(Path.Combine(targetFolder, "secret.txt"), "top secret");

        using var manager = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });
        byte[] oldPw = Encoding.UTF8.GetBytes("OldPassword#2026");
        byte[] newPw = Encoding.UTF8.GetBytes("NewPassword#2027");

        var vm = await manager.ProtectFolderAsync(targetFolder, oldPw);
        Assert.True(await manager.ChangePasswordAsync(vm.VaultId, oldPw, newPw));

        string metaPath = Path.Combine(vm.VaultStoreDirectory, "vault.meta");
        File.WriteAllBytes(metaPath, Array.Empty<byte>());
        var recovered = VaultManager.LoadVaultMetadataWithRecovery(vm.VaultStoreDirectory);

        Assert.Null(VaultCrypto.TryUnwrapMasterKey(oldPw, recovered));
        byte[]? mk = VaultCrypto.TryUnwrapMasterKey(newPw, recovered);
        Assert.NotNull(mk);
        CryptographicOperations.ZeroMemory(mk!);
    }

    [Fact]
    [Trait("Category", "WinFsp")]
    public async Task WinFsp_StandardUserMount_ReadWriteRename_OpenHandleGuard_AndDismount()
    {
        Assert.True(
            VaultMountManager.IsWinFspInstalled(out _),
            "WinFsp is not installed. Install WinFsp from https://winfsp.dev/rel/ to run WinFsp mount/dismount tests (or explicitly exclude with --filter Category!=WinFsp).");

        string targetFolder = Path.Combine(_sandboxRoot, "LiveMountTest");
        Directory.CreateDirectory(targetFolder);
        File.WriteAllText(Path.Combine(targetFolder, "seed.txt"), "Seed content");

        using var manager = new VaultManager(_appDataRoot, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandboxRoot });
        byte[] pw = Encoding.UTF8.GetBytes("LiveMount#2026");
        var vm = await manager.ProtectFolderAsync(targetFolder, pw);

        Assert.True(await manager.UnlockVaultAsync(vm.VaultId, pw, openInExplorer: false));
        Assert.True(Directory.Exists(targetFolder));
        Assert.Equal("Seed content", File.ReadAllText(Path.Combine(targetFolder, "seed.txt")));

        string newFile = Path.Combine(targetFolder, "report.txt");
        File.WriteAllText(newFile, "Draft v1");
        string renamedFile = Path.Combine(targetFolder, "report_final.txt");
        File.Move(newFile, renamedFile);
        Assert.Equal("Draft v1", File.ReadAllText(renamedFile));

        using (var openHandle = new FileStream(renamedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
        {
            var lockRes = manager.TryLockVault(vm.VaultId, force: false, out int openCount);
            Assert.Equal(LockAttemptResult.BlockedByOpenHandles, lockRes);
            Assert.True(openCount >= 1);
        }

        var finalLock = manager.TryLockVault(vm.VaultId, force: false, out int afterClose);
        Assert.Equal(LockAttemptResult.Locked, finalLock);
        Assert.Equal(0, afterClose);
        Assert.False(Directory.Exists(targetFolder));
        Assert.True(File.Exists(manager.GetStubPath(targetFolder)));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_sandboxRoot)) Directory.Delete(_sandboxRoot, recursive: true); } catch { }
    }
}

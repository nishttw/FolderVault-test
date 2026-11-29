using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FolderVault.Crypto;
using FolderVault.FileSystem;
using FolderVault.Models;
using FolderVault.Services;
using Microsoft.Win32;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

internal static class ReviewReport
{
    private static readonly object Gate = new();

    public static void Line(ITestOutputHelper output, string text)
    {
        output.WriteLine(text);
        string? path = Environment.GetEnvironmentVariable("REVIEW_REPORT");
        if (string.IsNullOrEmpty(path)) return;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        lock (Gate) File.AppendAllText(path, "- " + text + Environment.NewLine);
    }
}

public sealed class Phase2aTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;
    private readonly string _appData;
    private readonly string _vaultFolder;

    public Phase2aTests(ITestOutputHelper output)
    {
        _out = output;
        _sandbox = Path.Combine(Path.GetTempPath(), "FVPhase2a_" + Guid.NewGuid().ToString("N"));
        _appData = Path.Combine(_sandbox, "AppData");
        _vaultFolder = Path.Combine(_sandbox, "Vault");
        Directory.CreateDirectory(_appData);
        Directory.CreateDirectory(_vaultFolder);
    }

    public void Dispose() => TestHelpers.SafeDeleteDirectory(_sandbox);

    [Fact]
    public async Task Phase2a_2A2_SmallFiles_5000x1KB_AtLeast200FilesPerSecond()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        const int fileCount = 5000;
        const int fileSize = 1024;
        const int bucketSize = 1000;
        byte[] payload = new byte[fileSize];
        new Random(202602).NextBytes(payload);
        string expectedHash = Convert.ToHexString(SHA256.HashData(payload));

        var bucketRates = new double[fileCount / bucketSize];
        var bucketTimings = new EncryptedVaultFileSystem.FileSystemCallbackTimings?[fileCount / bucketSize];
        _ = m.TakeAndResetFileSystemTimings(vm.VaultId);
        var sw = Stopwatch.StartNew();
        var bucketSw = Stopwatch.StartNew();
        for (int i = 0; i < fileCount; i++)
        {
            byte[] data = (byte[])payload.Clone();
            data[0] = (byte)(i & 0xFF);
            data[1] = (byte)((i >> 8) & 0xFF);
            File.WriteAllBytes(Path.Combine(_vaultFolder, $"f_{i:D4}.bin"), data);

            if ((i + 1) % bucketSize == 0)
            {
                int bucketIdx = i / bucketSize;
                bucketRates[bucketIdx] = bucketSize / Math.Max(0.001, bucketSw.Elapsed.TotalSeconds);
                bucketTimings[bucketIdx] = m.TakeAndResetFileSystemTimings(vm.VaultId);
                bucketSw.Restart();
            }
        }
        sw.Stop();

        double filesPerSec = fileCount / Math.Max(0.001, sw.Elapsed.TotalSeconds);
        string per1kSummary = string.Join(" -> ", bucketRates.Select(r => $"{r:F0}"));
        ReviewReport.Line(_out, $"2A-2/2A-15 unlocked vault 5,000 x 1 KB: {sw.Elapsed.TotalSeconds:F2} s ({filesPerSec:F0} files/s; per-1k: {per1kSummary} files/s)");
        for (int b = 0; b < bucketTimings.Length; b++)
        {
            var t = bucketTimings[b];
            if (t == null) continue;
            int startFile = b * bucketSize + 1;
            int endFile = (b + 1) * bucketSize;
            ReviewReport.Line(
                _out,
                $"2A-22 timings [{startFile}-{endFile}] ({bucketRates[b]:F0} files/s): " +
                $"Create={t.Create.ElapsedMs:F1}ms({t.Create.Calls}) " +
                $"Open={t.Open.ElapsedMs:F1}ms({t.Open.Calls}) " +
                $"Write={t.Write.ElapsedMs:F1}ms({t.Write.Calls}) " +
                $"Cleanup={t.Cleanup.ElapsedMs:F1}ms({t.Cleanup.Calls}) " +
                $"Close={t.Close.ElapsedMs:F1}ms({t.Close.Calls}) " +
                $"GetSec={t.GetSecurityByName.ElapsedMs:F1}ms({t.GetSecurityByName.Calls}) " +
                $"ReadDir={t.ReadDirectory.ElapsedMs:F1}ms({t.ReadDirectory.Calls}) " +
                $"Overwrite={t.Overwrite.ElapsedMs:F1}ms({t.Overwrite.Calls}) " +
                $"GroupCommitFlush={t.GroupCommitFlush.ElapsedMs:F1}ms({t.GroupCommitFlush.Calls}) " +
                $"Checkpoint={t.Checkpoint.ElapsedMs:F1}ms({t.Checkpoint.Calls})");
        }
        Assert.True(filesPerSec >= 200.0, $"Expected >= 200 files/s, measured {filesPerSec:F1} files/s.");
        Assert.True(bucketRates[^1] >= bucketRates[0] * 0.5,
            $"Small-file rate degraded too sharply as vault grew: first 1k = {bucketRates[0]:F1} files/s, last 1k = {bucketRates[^1]:F1} files/s.");

        // Lock commits any buffered writes and removes group-commit WAL files cleanly.
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.False(Directory.Exists(VaultGroupJournal.GetJournalDirectory(vm.VaultStoreDirectory)));

        // Re-unlock and spot-check file count + content integrity.
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        string[] files = Directory.GetFiles(_vaultFolder, "*.bin");
        Assert.Equal(fileCount, files.Length);

        foreach (int idx in new[] { 0, 1, 511, 512, 2499, 4999 })
        {
            byte[] readBack = File.ReadAllBytes(Path.Combine(_vaultFolder, $"f_{idx:D4}.bin"));
            Assert.Equal(fileSize, readBack.Length);
            Assert.Equal((byte)(idx & 0xFF), readBack[0]);
            Assert.Equal((byte)((idx >> 8) & 0xFF), readBack[1]);
            readBack[0] = payload[0];
            readBack[1] = payload[1];
            Assert.Equal(expectedHash, Convert.ToHexString(SHA256.HashData(readBack)));
        }

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
    }

    [Fact]
    public async Task Phase2a_2A2_GroupCommit_CrashRecovery_RecoversCommittedBatchEvenIfBlobsLostFromPageCache()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        // Populate a small vault, wait <= 1s for the group commit, snapshot storeDir before clean Lock,
        // and wipe un-flushed .fvb blobs to prove gcwal + manifest.enc alone restore every file.
        string vaultId;
        string storeDir;
        var expected = new Dictionary<string, byte[]>();
        var rng = new Random(202603);

        using (var m = TestHelpers.NewManager(_appData, _sandbox))
        {
            var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
            vaultId = vm.VaultId;
            storeDir = vm.VaultStoreDirectory;
            Assert.True(await m.UnlockVaultAsync(vaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            for (int i = 0; i < 12; i++)
            {
                byte[] data = new byte[1024 + i * 37];
                rng.NextBytes(data);
                string name = $"crash_{i:D2}.dat";
                expected[name] = data;
                File.WriteAllBytes(Path.Combine(_vaultFolder, name), data);
            }

            // Wait up to 950 ms (< 1 s crash rule) and at least one full group-commit interval (500 ms > 350 ms)
            // after closing the final file so an earlier timer split during the loop never misses later files.
            string gcwalLiveDir = VaultGroupJournal.GetJournalDirectory(storeDir);
            var waitSw = Stopwatch.StartNew();
            while (waitSw.ElapsedMilliseconds < 950)
            {
                if (waitSw.ElapsedMilliseconds >= 500 &&
                    Directory.Exists(gcwalLiveDir) &&
                    Directory.GetFiles(gcwalLiveDir, "batch_*.wal").Length > 0 &&
                    Directory.GetFiles(gcwalLiveDir, "*.tmp").Length == 0)
                {
                    break;
                }
                await Task.Delay(25);
            }
            await Task.Delay(50);

            string crashCopy = Path.Combine(_sandbox, "StoreCrashSnapshot");
            CopyDirectory(storeDir, crashCopy);

            string gcwalDir = VaultGroupJournal.GetJournalDirectory(crashCopy);
            Assert.True(Directory.Exists(gcwalDir) && Directory.GetFiles(gcwalDir, "batch_*.wal").Length > 0,
                "Expected closed files to be durably flushed to gcwal within 1 second.");

            Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vaultId, force: false, out _));

            TestHelpers.SafeDeleteDirectory(storeDir);
            CopyDirectory(crashCopy, storeDir);
            foreach (string fvb in Directory.GetFiles(Path.Combine(storeDir, "blobs"), "*.fvb"))
                File.Delete(fvb);
        }

        using (var mAfterCrash = TestHelpers.NewManager(_appData, _sandbox))
        {
            Assert.True(await mAfterCrash.UnlockVaultAsync(vaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            foreach (var kv in expected)
            {
                byte[] actual = File.ReadAllBytes(Path.Combine(_vaultFolder, kv.Key));
                Assert.Equal(kv.Value, actual);
            }
            Assert.Equal(LockAttemptResult.Locked, mAfterCrash.TryLockVault(vaultId, force: false, out _));
        }
    }

    [Fact]
    public void Phase2a_2A3_RemoveNeverShowExt_DeletesLegacyValuesFromExtAndProgId()
    {
        string testRootName = @"Software\FolderVault_2A3_Test_" + Guid.NewGuid().ToString("N");
        try
        {
            using var testClasses = Registry.CurrentUser.CreateSubKey(testRootName);
            using (var ext = testClasses.CreateSubKey(".fvault"))
            {
                ext.SetValue(string.Empty, "FolderVault.ProtectedFolder");
                ext.SetValue("NeverShowExt", string.Empty);
            }
            using (var prog = testClasses.CreateSubKey("FolderVault.ProtectedFolder"))
            {
                prog.SetValue(string.Empty, "Protected Folder (FolderVault)");
                prog.SetValue("NeverShowExt", string.Empty);
            }

            ShellIntegration.RemoveNeverShowExt(testClasses);

            using (var extAfter = testClasses.OpenSubKey(".fvault"))
                Assert.Null(extAfter?.GetValue("NeverShowExt"));
            using (var progAfter = testClasses.OpenSubKey("FolderVault.ProtectedFolder"))
                Assert.Null(progAfter?.GetValue("NeverShowExt"));
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testRootName, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public void Phase2a_2A4_SafeExceptionLogger_WritesSanitizedLogWithoutSecrets()
    {
        string logDir = Path.Combine(_sandbox, "Logs");
        var ex = new InvalidOperationException(
            "Mount failed with password=SuperSecretPassword123! masterKey=DeadBeefKey456 and secret='TopSecretToken'");

        string? logPath = SafeExceptionLogger.Log("Phase2aTest", ex, logDir);
        Assert.NotNull(logPath);
        Assert.True(File.Exists(logPath));

        string logged = File.ReadAllText(logPath!);
        Assert.Contains("InvalidOperationException", logged);
        Assert.Contains("Phase2aTest", logged);
        Assert.DoesNotContain("SuperSecretPassword123!", logged);
        Assert.DoesNotContain("DeadBeefKey456", logged);
        Assert.DoesNotContain("TopSecretToken", logged);

        string userMsg = SafeExceptionLogger.BuildUserErrorMessage("Unexpected failure.", logDir);
        Assert.Contains(logDir, userMsg);
    }

    [Fact]
    public void Phase2a_2A12_SafeExceptionLogger_RedactsDriveUncAndUnicodePaths()
    {
        string logDir = Path.Combine(_sandbox, "PathScrubLogs");
        string mountRoot = Path.Combine(_sandbox, "SecretMount");
        SafeExceptionLogger.RegisterSensitiveRoot(mountRoot);
        try
        {
            string unicodeName = "गोपनीय_दस्तावेज़_🔑.pdf";
            string drivePath = $@"X:\Private Folder\TaxReturns\2026\{unicodeName}";
            string uncPath = $@"\\fileserver\confidential\share\Payroll\{unicodeName}";
            string mountUnquoted = Path.Combine(mountRoot, "SubDir", "budget_q4.xlsx");

            var ex = new FileNotFoundException(
                $"Could not open '{drivePath}', fallback '{uncPath}', or mount entry {mountUnquoted}.");

            string? logPath = SafeExceptionLogger.Log("Phase2aPathTest", ex, logDir);
            Assert.NotNull(logPath);
            string logged = File.ReadAllText(logPath!);

            Assert.DoesNotContain("Private Folder", logged);
            Assert.DoesNotContain("TaxReturns", logged);
            Assert.DoesNotContain("fileserver", logged);
            Assert.DoesNotContain("confidential", logged);
            Assert.DoesNotContain("Payroll", logged);
            Assert.DoesNotContain("गोपनीय_दस्तावेज़", logged);
            Assert.DoesNotContain("budget_q4", logged);
            Assert.Contains("[PATH]", logged);
        }
        finally
        {
            SafeExceptionLogger.UnregisterSensitiveRoot(mountRoot);
        }
    }

    [Fact]
    public async Task Phase2a_2A14_VaultMetadata_RejectsAnyBitFlipStrictJsonAndUpgradesLegacyOnce()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        string metaPath = Path.Combine(vm.VaultStoreDirectory, "vault.meta");
        string bakPath = Path.Combine(vm.VaultStoreDirectory, "vault.meta.bak");

        byte[] cleanRaw = File.ReadAllBytes(metaPath);
        string cleanJson = Encoding.UTF8.GetString(cleanRaw);
        Assert.Contains("\"MetadataMacBase64\"", cleanJson);

        // Remove .bak when testing isolated primary tamper cases
        File.Delete(bakPath);

        string[] tamperStrings =
        {
            cleanJson.Replace($"\"DisplayName\": \"{vm.DisplayName}\"", "\"DisplayName\": \"Xampered\""),
            cleanJson.Replace("\"KdfAlgorithm\": \"Argon2id\"", "\"KdfAlgorithm\": \"Argon2id\"").Replace("\"Argon2id\"", "\"Argon2i \""),
            cleanJson.Replace("\r\n", "\n"),
            cleanJson.Replace("\"DisplayName\"", "\"ExtraUnknown\": 1,\r\n  \"DisplayName\""),
            cleanJson.Replace("\"KdfParallelism\": 4,", "\"KdfParallelism\": 4,\r\n  \"KdfParallelism\": 4,"),
        };

        foreach (string tampered in tamperStrings)
        {
            File.WriteAllBytes(metaPath, Encoding.UTF8.GetBytes(tampered));
            Assert.Throws<CryptographicException>(() =>
                VaultManager.UnwrapAndVerifyVaultMetadata(
                    vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _));
        }

        // Non-canonical base64 padding bit flip in SaltBase64 (flip unused trailing padding bit 0 -> non-zero).
        // Replace via JSON property regex because System.Text.Json escapes '+' as '\u002B' on disk.
        VaultMetadata parsed = VaultCrypto.ParseVaultMetadataStrict(cleanRaw);
        char lastSalt = parsed.SaltBase64[^2];
        const string b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        int lastSaltIdx = b64Alphabet.IndexOf(lastSalt);
        Assert.True(lastSaltIdx >= 0);
        char badSalt = b64Alphabet[lastSaltIdx ^ 1];
        string flippedSaltJson = System.Text.RegularExpressions.Regex.Replace(
            cleanJson,
            "(\"SaltBase64\":\\s*\")([^\"]+)(\")",
            mSalt => mSalt.Groups[1].Value + parsed.SaltBase64[..^2] + badSalt + "=" + mSalt.Groups[3].Value);
        Assert.NotEqual(cleanJson, flippedSaltJson);
        File.WriteAllBytes(metaPath, Encoding.UTF8.GetBytes(flippedSaltJson));
        Assert.Throws<CryptographicException>(() =>
            VaultManager.UnwrapAndVerifyVaultMetadata(
                vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _));

        // Flip 1 bit in OriginalFolderPath casing (upper/lower unchanged in AAD, caught by full-file MAC)
        int pathIdx = cleanJson.IndexOf("\"OriginalFolderPath\":", StringComparison.Ordinal);
        int pathLineEnd = cleanJson.IndexOf('\n', pathIdx);
        int vaultWordPos = cleanJson.LastIndexOf("Vault", pathLineEnd, pathLineEnd - pathIdx, StringComparison.Ordinal);
        Assert.True(vaultWordPos > pathIdx);
        byte[] caseFlipped = (byte[])cleanRaw.Clone();
        caseFlipped[vaultWordPos] ^= 0x20;
        File.WriteAllBytes(metaPath, caseFlipped);
        Assert.Throws<CryptographicException>(() =>
            VaultManager.UnwrapAndVerifyVaultMetadata(
                vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _));

        // Flip 1 bit inside MetadataMacBase64 (flip data bit 0x04 / 0x01; if non-base64 or wrong MAC, still rejected)
        byte[] macFlipped = (byte[])cleanRaw.Clone();
        int macProp = cleanJson.IndexOf("\"MetadataMacBase64\": \"", StringComparison.Ordinal);
        macFlipped[macProp + 23] ^= 0x01;
        File.WriteAllBytes(metaPath, macFlipped);
        Assert.Throws<CryptographicException>(() =>
            VaultManager.UnwrapAndVerifyVaultMetadata(
                vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _));

        // Flip 1 bit in LastPasswordChangeUtc / CreatedUtc on an isolated v3 primary (T5-like path) -> rejected
        byte[] tsFlipped = (byte[])cleanRaw.Clone();
        int createdIdx = cleanJson.IndexOf("\"CreatedUtc\": \"", StringComparison.Ordinal);
        tsFlipped[createdIdx + 20] ^= 0x01;
        File.WriteAllBytes(metaPath, tsFlipped);
        Assert.Throws<CryptographicException>(() =>
            VaultManager.UnwrapAndVerifyVaultMetadata(
                vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _));

        // Intact .bak fallback restores verified copy and notifies user; bad .bak still fails
        File.WriteAllBytes(bakPath, cleanRaw);
        var notices = new List<string>();
        byte[]? recoveredMk = VaultManager.UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, TestHelpers.DefaultPassword, true, notices.Add, out _);
        Assert.NotNull(recoveredMk);
        CryptographicOperations.ZeroMemory(recoveredMk!);
        Assert.Contains(notices, n => n.Contains("vault.meta.bak", StringComparison.OrdinalIgnoreCase));

        // Genuine legacy v2 vault (without MetadataMacBase64 and with v2 manifest) upgrades once to v3 and notifies user
        byte[]? mkForLegacy = VaultManager.UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out VaultMetadata v3Meta);
        Assert.NotNull(mkForLegacy);
        try
        {
            DowngradeVaultToAuthenticLegacyV2(vm.VaultStoreDirectory, TestHelpers.DefaultPassword, mkForLegacy!, v3Meta);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mkForLegacy!);
        }

        notices.Clear();
        byte[]? legacyMk = VaultManager.UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, TestHelpers.DefaultPassword, true, notices.Add, out VaultMetadata upgraded);
        Assert.NotNull(legacyMk);
        CryptographicOperations.ZeroMemory(legacyMk!);
        Assert.Equal(VaultCrypto.AuthenticatedFormatVersion, upgraded.FormatVersion);
        Assert.False(string.IsNullOrEmpty(upgraded.MetadataMacBase64));
        Assert.Contains(notices, n => n.Contains("MAC", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Phase2a_2A11_GroupJournal_RejectsRollbackReplayAndRenamedBatchesAndPreservesMonotonicSeq()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var warnings = new List<string>();
        m.StatusMessage += msg => warnings.Add(msg);

        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        string storeDir = vm.VaultStoreDirectory;
        string gcwalDir = VaultGroupJournal.GetJournalDirectory(storeDir);

        // (a) Copy an active batch aside, let it checkpoint, write a newer version, drop old batch back, remount.
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        string targetFile = Path.Combine(_vaultFolder, "versioned.txt");
        byte[] oldBytes = Encoding.UTF8.GetBytes("version-1-old-rollback-bait");
        File.WriteAllBytes(targetFile, oldBytes);

        // Wait for group commit batch_00000001.wal + manifest.enc
        var waitSw = Stopwatch.StartNew();
        string? savedOldBatchPath = null;
        while (waitSw.ElapsedMilliseconds < 2000)
        {
            if (Directory.Exists(gcwalDir))
            {
                savedOldBatchPath = Directory.GetFiles(gcwalDir, "batch_*.wal").FirstOrDefault();
                if (savedOldBatchPath != null)
                    break;
            }
            await Task.Delay(25);
        }
        Assert.NotNull(savedOldBatchPath);

        string copiedOldBatch = Path.Combine(_sandbox, "stolen_batch_00000001.wal");
        File.Copy(savedOldBatchPath!, copiedOldBatch, overwrite: true);

        // Lock checkpoints batch 1 and cleans up gcwal.
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.False(Directory.Exists(gcwalDir));

        // Re-unlock, overwrite targetFile with v2 AND write a second small file so session 2 writes batch >= 2.
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        byte[] newBytes = Encoding.UTF8.GetBytes("version-2-authoritative-newer-content");
        File.WriteAllBytes(targetFile, newBytes);
        File.WriteAllBytes(Path.Combine(_vaultFolder, "second_file.txt"), Encoding.UTF8.GetBytes("session-2-file"));

        string[] secondSessionBatches = Array.Empty<string>();
        var wait2 = Stopwatch.StartNew();
        while (wait2.ElapsedMilliseconds < 1500)
        {
            if (Directory.Exists(gcwalDir))
            {
                secondSessionBatches = Directory.GetFiles(gcwalDir, "batch_*.wal");
                if (secondSessionBatches.Length > 0)
                    break;
            }
            await Task.Delay(25);
        }
        Assert.NotEmpty(secondSessionBatches);
        // Sequence numbers must never restart at 0 or 1 across mounts.
        Assert.DoesNotContain(secondSessionBatches, p =>
            Path.GetFileName(p).Equals("batch_00000001.wal", StringComparison.OrdinalIgnoreCase));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        // Attacker plants stolen old batch_00000001.wal back into gcwal\ before next unlock.
        Directory.CreateDirectory(gcwalDir);
        File.Copy(copiedOldBatch, Path.Combine(gcwalDir, "batch_00000001.wal"), overwrite: true);

        warnings.Clear();
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        Assert.Equal(newBytes, File.ReadAllBytes(targetFile));
        Assert.Contains(warnings, w => w.Contains("Rejected", StringComparison.OrdinalIgnoreCase));
        Assert.False(File.Exists(Path.Combine(gcwalDir, "batch_00000001.wal")));

        // (b) Rename batch_5 -> batch_9: create batch 5 explicitly via manifest+journal and verify rejection.
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        byte[] mk = VaultManager.UnwrapAndVerifyVaultMetadata(storeDir, TestHelpers.DefaultPassword, false, null, out _)!;
        byte[] manifestKey = VaultCrypto.DeriveManifestKey(mk, vm.VaultId);
        byte[] contentKey = VaultCrypto.DeriveContentRootKey(mk, vm.VaultId);
        try
        {
            var manifest = VaultCrypto.LoadEncryptedManifest(Path.Combine(storeDir, "manifest.enc"), manifestKey, vm.VaultId);
            Guid targetBlobId = manifest.Entries["\\versioned.txt"].BlobId;
            string fakeBlobPath = Path.Combine(_sandbox, "temp5.fvb");
            byte[] olderPayload = Encoding.UTF8.GetBytes("batch5-spoofed-as-batch9");
            using (var s = ChunkedFileStore.CreateNew(fakeBlobPath, targetBlobId, contentKey, flushToDisk: true))
                s.Write(0, olderPayload);
            byte[] fvb5 = File.ReadAllBytes(fakeBlobPath);

            // Bind batch 5 with sequence 5, then rename file on disk to batch_00000009.wal
            string epoch = VaultGroupJournal.EnsureEpochInitialized(manifest);
            VaultGroupJournal.WriteBatch(
                storeDir,
                epoch,
                sequenceNumber: 5,
                new Dictionary<Guid, byte[]> { [targetBlobId] = fvb5 },
                manifestKey,
                vm.VaultId);

            string p5 = Path.Combine(gcwalDir, "batch_00000005.wal");
            string p9 = Path.Combine(gcwalDir, "batch_00000009.wal");
            File.Move(p5, p9, overwrite: true);

            var replayWarnings = new List<string>();
            var replayRes = VaultGroupJournal.ReplayPendingIfAny(storeDir, manifest, manifestKey, vm.VaultId, replayWarnings.Add);
            Assert.NotEmpty(replayRes.Rejected);
            Assert.Equal(0, replayRes.AppliedBlobCount);
            Assert.Contains(replayRes.Rejected, r => r.FileName == "batch_00000009.wal");

            // Unlock also confirms versioned.txt was NOT replaced by batch 5's payload
            Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            Assert.Equal(newBytes, File.ReadAllBytes(targetFile));
            Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mk);
            CryptographicOperations.ZeroMemory(manifestKey);
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    [Fact]
    public async Task Phase2a_2A15_ManifestDeltaLog_RecoversAddsDeletesAndRenamesWithoutBaseManifestCompaction()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string vaultId;
        string storeDir;
        byte[] keepData = Encoding.UTF8.GetBytes("renamed-delta-survives");
        string crashSnapshot = Path.Combine(_sandbox, "DeltaCrashSnapshot");

        using (var m = TestHelpers.NewManager(_appData, _sandbox))
        {
            var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
            vaultId = vm.VaultId;
            storeDir = vm.VaultStoreDirectory;
            Assert.True(await m.UnlockVaultAsync(vaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            string baseManifestPath = Path.Combine(storeDir, "manifest.enc");
            DateTime baseManifestStamp = File.GetLastWriteTimeUtc(baseManifestPath);

            string pDelete = Path.Combine(_vaultFolder, "to_delete.txt");
            string pBeforeRename = Path.Combine(_vaultFolder, "before.txt");
            string subDir = Path.Combine(_vaultFolder, "MovedDir");
            File.WriteAllText(pDelete, "delete-me");
            File.WriteAllBytes(pBeforeRename, keepData);
            Directory.CreateDirectory(subDir);

            // Wait <= 950 ms for delta batch #1 to commit before delete & rename
            string gcwalLiveDir = VaultGroupJournal.GetJournalDirectory(storeDir);
            var w1 = Stopwatch.StartNew();
            while (w1.ElapsedMilliseconds < 950 &&
                   (!Directory.Exists(gcwalLiveDir) || Directory.GetFiles(gcwalLiveDir, "batch_*.wal").Length == 0))
            {
                await Task.Delay(25);
            }
            Assert.True(Directory.Exists(gcwalLiveDir) && Directory.GetFiles(gcwalLiveDir, "batch_*.wal").Length >= 1);

            File.Delete(pDelete);
            string pAfterRename = Path.Combine(subDir, "after.txt");
            File.Move(pBeforeRename, pAfterRename);

            await Task.Delay(100);

            // Base manifest.enc should NOT have been rewritten on every batch.
            Assert.Equal(baseManifestStamp, File.GetLastWriteTimeUtc(baseManifestPath));

            CopyDirectory(storeDir, crashSnapshot);
            Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vaultId, force: false, out _));

            TestHelpers.SafeDeleteDirectory(storeDir);
            CopyDirectory(crashSnapshot, storeDir);
            foreach (string fvb in Directory.GetFiles(Path.Combine(storeDir, "blobs"), "*.fvb"))
                File.Delete(fvb);
        }

        using (var mRecovered = TestHelpers.NewManager(_appData, _sandbox))
        {
            Assert.True(await mRecovered.UnlockVaultAsync(vaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            Assert.False(File.Exists(Path.Combine(_vaultFolder, "to_delete.txt")));
            Assert.False(File.Exists(Path.Combine(_vaultFolder, "before.txt")));
            Assert.Equal(keepData, File.ReadAllBytes(Path.Combine(_vaultFolder, "MovedDir", "after.txt")));
            Assert.Equal(LockAttemptResult.Locked, mRecovered.TryLockVault(vaultId, force: false, out _));
        }
    }

    [Fact]
    public async Task Phase2a_2A13_SmallToLargeGrowth_CrashRecovery_NeverCorrupts()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string vaultId;
        string storeDir;
        byte[] data1Kb = new byte[1024];
        byte[] extraTail = new byte[1024 * 1024 - 1024];
        var rng = new Random(202613);
        rng.NextBytes(data1Kb);
        rng.NextBytes(extraTail);

        byte[] expected1Mb = new byte[1024 * 1024];
        Buffer.BlockCopy(data1Kb, 0, expected1Mb, 0, data1Kb.Length);
        Buffer.BlockCopy(extraTail, 0, expected1Mb, data1Kb.Length, extraTail.Length);
        string expected1MbSha = Convert.ToHexString(SHA256.HashData(expected1Mb));

        string crashSnapshot = Path.Combine(_sandbox, "GrowCrashSnapshot");

        using (var m = TestHelpers.NewManager(_appData, _sandbox))
        {
            var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
            vaultId = vm.VaultId;
            storeDir = vm.VaultStoreDirectory;
            Assert.True(await m.UnlockVaultAsync(vaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            string targetPath = Path.Combine(_vaultFolder, "grow.bin");
            File.WriteAllBytes(targetPath, data1Kb);

            // Wait <= 950 ms until the 1 KB file enters an active group batch (not checkpointed yet).
            string gcwalDir = VaultGroupJournal.GetJournalDirectory(storeDir);
            var w = Stopwatch.StartNew();
            while (w.ElapsedMilliseconds < 950 &&
                   (!Directory.Exists(gcwalDir) || Directory.GetFiles(gcwalDir, "batch_*.wal").Length == 0))
            {
                await Task.Delay(25);
            }
            Assert.True(Directory.Exists(gcwalDir) && Directory.GetFiles(gcwalDir, "batch_*.wal").Length > 0,
                "Expected 1 KB file to enter an uncheckpointed group batch within 1 s.");

            // Before checkpointing, grow the SAME file from 1 KB to 1 MB through normal WinFsp path and close it.
            using (var fs = new FileStream(targetPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                fs.Seek(0, SeekOrigin.End);
                fs.Write(extraTail, 0, extraTail.Length);
            }

            // Wait > 1 second after closing the 1 MB handle, then snapshot store WITHOUT clean Lock checkpoint.
            await Task.Delay(1100);
            CopyDirectory(storeDir, crashSnapshot);

            Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vaultId, force: false, out _));

            // Simulate crash by replacing store with pre-Lock crash snapshot.
            TestHelpers.SafeDeleteDirectory(storeDir);
            CopyDirectory(crashSnapshot, storeDir);
        }

        using (var mAfterCrash = TestHelpers.NewManager(_appData, _sandbox))
        {
            Assert.True(await mAfterCrash.UnlockVaultAsync(vaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            byte[] actual = File.ReadAllBytes(Path.Combine(_vaultFolder, "grow.bin"));
            Assert.Equal(expected1Mb.Length, actual.Length);
            Assert.Equal(expected1MbSha, Convert.ToHexString(SHA256.HashData(actual)));
            Assert.Equal(LockAttemptResult.Locked, mAfterCrash.TryLockVault(vaultId, force: false, out _));
        }
    }

    [Fact]
    public async Task Phase2a_2A16_RenameIntoSelfOrSubfolder_ReturnsStatusInvalidParameter()
    {
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        byte[] mk = VaultManager.UnwrapAndVerifyVaultMetadata(vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _)!;
        try
        {
            using var fs = new EncryptedVaultFileSystem(vm.VaultId, vm.DisplayName, vm.VaultStoreDirectory, mk);
            Assert.Equal(0, fs.Create("\\Parent", EncryptedVaultFileSystem.FILE_DIRECTORY_FILE, 0, 0, null!, 0, out _, out var parentDesc, out _, out _));
            fs.Cleanup(parentDesc, parentDesc, "\\Parent", 0);
            fs.Close(parentDesc, parentDesc);

            Assert.Equal(0, fs.Create("\\Parent\\Sub", EncryptedVaultFileSystem.FILE_DIRECTORY_FILE, 0, 0, null!, 0, out _, out var subDesc, out _, out _));
            fs.Cleanup(subDesc, subDesc, "\\Parent\\Sub", 0);
            fs.Close(subDesc, subDesc);

            // Moving a folder onto itself or inside its own subtree must fail with STATUS_INVALID_PARAMETER.
            Assert.Equal(EncryptedVaultFileSystem.STATUS_INVALID_PARAMETER, fs.Rename(null!, null!, "\\Parent", "\\Parent", false));
            Assert.Equal(EncryptedVaultFileSystem.STATUS_INVALID_PARAMETER, fs.Rename(null!, null!, "\\Parent", "\\Parent\\Sub\\Nested", false));
            Assert.Equal(EncryptedVaultFileSystem.STATUS_INVALID_PARAMETER, fs.Rename(null!, null!, "\\Parent", "\\Parent\\DirectChild", false));

            // Case-only rename must remain allowed.
            Assert.Equal(EncryptedVaultFileSystem.STATUS_SUCCESS, fs.Rename(null!, null!, "\\Parent", "\\PARENT", false));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mk);
        }
    }

    [Fact]
    public async Task Phase2a_2A18_VaultMetadata_BlocksMacStrippingAndVersionDowngrades()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        // Part 1: (a) & (b) on a fresh v3 upgraded vault
        using (var m = TestHelpers.NewManager(_appData, _sandbox))
        {
            File.WriteAllText(Path.Combine(_vaultFolder, "secret.txt"), "downgrade guard payload");
            var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
            string metaPath = Path.Combine(vm.VaultStoreDirectory, "vault.meta");
            string bakPath = Path.Combine(vm.VaultStoreDirectory, "vault.meta.bak");

            byte[] cleanV3 = File.ReadAllBytes(metaPath);
            string cleanV3Json = Encoding.UTF8.GetString(cleanV3);
            Assert.Contains("\"FormatVersion\": 3", cleanV3Json);
            Assert.Contains("\"MetadataMacBase64\"", cleanV3Json);

            // (a) Delete MetadataMacBase64 on v3 vault.meta -> unlock rejected (both with .bak intact and .bak deleted)
            string strippedJson = System.Text.RegularExpressions.Regex.Replace(
                cleanV3Json, @",\s*""MetadataMacBase64"":\s*""[^""]+""", string.Empty);
            File.WriteAllBytes(metaPath, Encoding.UTF8.GetBytes(strippedJson));

            await Assert.ThrowsAsync<CryptographicException>(() =>
                m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            File.Delete(bakPath);
            await Assert.ThrowsAsync<CryptographicException>(() =>
                m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            // Restore clean v3 vault.meta & .bak before testing (b)
            File.WriteAllBytes(metaPath, cleanV3);
            File.WriteAllBytes(bakPath, cleanV3);

            // (b) Delete MetadataMacBase64 AND change DisplayName -> rejected, not re-signed, and .bak/DisplayName unchanged
            string originalDisplayName = vm.DisplayName;
            string tamperedJson = strippedJson.Replace(
                $"\"DisplayName\": \"{originalDisplayName}\"",
                "\"DisplayName\": \"EvilVaultName\"");
            byte[] tamperedBytes = Encoding.UTF8.GetBytes(tamperedJson);
            File.WriteAllBytes(metaPath, tamperedBytes);

            using var mReloaded = TestHelpers.NewManager(_appData, _sandbox);
            await Assert.ThrowsAsync<CryptographicException>(() =>
                mReloaded.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            // Untrusted tampering was never accepted, signed, or applied to .bak / loaded vault listing
            Assert.Equal(tamperedBytes, File.ReadAllBytes(metaPath));
            var bakMeta = VaultCrypto.ParseVaultMetadataStrict(File.ReadAllBytes(bakPath));
            Assert.Equal(originalDisplayName, bakMeta.DisplayName);
            Assert.Equal(originalDisplayName, Assert.Single(mReloaded.Vaults).DisplayName);

            // Also verify rejection without .bak present and ensure primary file is never re-signed
            File.Delete(bakPath);
            using var mReloadedNoBak = TestHelpers.NewManager(_appData, _sandbox);
            await Assert.ThrowsAsync<CryptographicException>(() =>
                mReloadedNoBak.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            Assert.Equal(tamperedBytes, File.ReadAllBytes(metaPath));
        }

        // Part 2: (d) & (c) on a separate sandbox with an authentic legacy v2 vault
        string legacySandbox = Path.Combine(Path.GetTempPath(), "FVPhase2aLegacy_" + Guid.NewGuid().ToString("N"));
        try
        {
            string legacyAppData = Path.Combine(legacySandbox, "AppData");
            string legacyTarget = Path.Combine(legacySandbox, "LegacyDocs");
            Directory.CreateDirectory(legacyAppData);
            Directory.CreateDirectory(legacyTarget);
            File.WriteAllText(Path.Combine(legacyTarget, "doc.txt"), "legacy data must stay safe");

            using var mLegacy = TestHelpers.NewManager(legacyAppData, legacySandbox);
            var lvm = await mLegacy.ProtectFolderAsync(legacyTarget, TestHelpers.DefaultPassword);
            string storeDir = lvm.VaultStoreDirectory;
            string metaPath = Path.Combine(storeDir, "vault.meta");
            string bakPath = Path.Combine(storeDir, "vault.meta.bak");
            string manifestPath = Path.Combine(storeDir, "manifest.enc");

            byte[] mk = VaultManager.UnwrapAndVerifyVaultMetadata(
                storeDir, TestHelpers.DefaultPassword, false, null, out VaultMetadata curMeta)!;
            try
            {
                DowngradeVaultToAuthenticLegacyV2(storeDir, TestHelpers.DefaultPassword, mk, curMeta);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(mk);
            }

            byte[] preUpgradeV2Meta = File.ReadAllBytes(metaPath);

            // (d) Genuine legacy v2 vault upgrades once on first unlock, bumps FormatVersion=3, sets manifest policy
            var upgradeNotices = new List<string>();
            mLegacy.StatusMessage += msg =>
            {
                if (msg.Contains("Security upgrade", StringComparison.OrdinalIgnoreCase))
                    upgradeNotices.Add(msg);
            };

            Assert.True(await mLegacy.UnlockVaultAsync(lvm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            Assert.Equal("legacy data must stay safe", File.ReadAllText(Path.Combine(legacyTarget, "doc.txt")));
            Assert.Equal(LockAttemptResult.Locked, mLegacy.TryLockVault(lvm.VaultId, force: true, out _));
            Assert.Single(upgradeNotices);

            VaultMetadata upgradedPri = VaultCrypto.ParseVaultMetadataStrict(File.ReadAllBytes(metaPath));
            VaultMetadata upgradedBak = VaultCrypto.ParseVaultMetadataStrict(File.ReadAllBytes(bakPath));
            Assert.Equal(VaultCrypto.AuthenticatedFormatVersion, upgradedPri.FormatVersion);
            Assert.Equal(VaultCrypto.AuthenticatedFormatVersion, upgradedBak.FormatVersion);
            Assert.False(string.IsNullOrEmpty(upgradedPri.MetadataMacBase64));
            Assert.False(string.IsNullOrEmpty(upgradedBak.MetadataMacBase64));

            byte[] mkAfter = VaultManager.UnwrapAndVerifyVaultMetadata(
                storeDir, TestHelpers.DefaultPassword, false, null, out _)!;
            try
            {
                byte[] manifestKey = VaultCrypto.DeriveManifestKey(mkAfter, lvm.VaultId);
                try
                {
                    VaultManifest mDisk = VaultCrypto.LoadEncryptedManifest(manifestPath, manifestKey, lvm.VaultId);
                    Assert.True(mDisk.MetadataMacRequired);
                    Assert.Equal(VaultCrypto.AuthenticatedFormatVersion, mDisk.MinMetadataFormatVersion);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(manifestKey);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(mkAfter);
            }

            // Second unlock must not re-upgrade or emit duplicate upgrade notices
            Assert.True(await mLegacy.UnlockVaultAsync(lvm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            Assert.Equal(LockAttemptResult.Locked, mLegacy.TryLockVault(lvm.VaultId, force: true, out _));
            Assert.Single(upgradeNotices);

            // (c) Replace vault.meta with pre-upgrade v2 copy -> rejected (even with v3 .bak intact or v2 .bak)
            File.WriteAllBytes(metaPath, preUpgradeV2Meta);
            await Assert.ThrowsAsync<CryptographicException>(() =>
                mLegacy.UnlockVaultAsync(lvm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            File.WriteAllBytes(bakPath, preUpgradeV2Meta);
            await Assert.ThrowsAsync<CryptographicException>(() =>
                mLegacy.UnlockVaultAsync(lvm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

            // .bak fallback also cannot downgrade: damaged primary + pre-upgrade v2 .bak -> rejected and damaged primary preserved
            byte[] damagedPrimary = Encoding.UTF8.GetBytes("{ corrupt primary");
            File.WriteAllBytes(metaPath, damagedPrimary);
            await Assert.ThrowsAsync<CryptographicException>(() =>
                mLegacy.UnlockVaultAsync(lvm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
            Assert.Equal(damagedPrimary, File.ReadAllBytes(metaPath));
        }
        finally
        {
            TestHelpers.SafeDeleteDirectory(legacySandbox);
        }
    }

    private static void DowngradeVaultToAuthenticLegacyV2(
        string vaultStoreDir,
        byte[] passwordUtf8,
        byte[] masterKey,
        VaultMetadata currentMeta)
    {
        byte[] manifestKey = VaultCrypto.DeriveManifestKey(masterKey, currentMeta.VaultId);
        try
        {
            string manifestPath = Path.Combine(vaultStoreDir, "manifest.enc");
            var manifest = VaultCrypto.LoadEncryptedManifest(manifestPath, manifestKey, currentMeta.VaultId);
            manifest.MetadataMacRequired = false;
            manifest.MinMetadataFormatVersion = VaultCrypto.LegacyFormatVersion;
            VaultCrypto.SaveEncryptedManifest(manifestPath, manifest, manifestKey, currentMeta.VaultId);
            File.Copy(manifestPath, manifestPath + ".bak", overwrite: true);

            currentMeta.FormatVersion = VaultCrypto.LegacyFormatVersion;
            currentMeta.MetadataMacBase64 = null;
            VaultCrypto.WrapMasterKey(passwordUtf8, masterKey, currentMeta);

            byte[] rawV2 = JsonSerializer.SerializeToUtf8Bytes(currentMeta, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllBytes(Path.Combine(vaultStoreDir, "vault.meta"), rawV2);
            File.WriteAllBytes(Path.Combine(vaultStoreDir, "vault.meta.bak"), rawV2);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestKey);
        }
    }

    [Fact]
    public async Task Phase2a_2A25_Diagnostic_T5Case0And2A14BitFlips_LogExactBytesAndBranches()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        // Part A: Exact T5 case 0 reproduction (seed 20261128, SettingsCommitted template -> copied work dir, delete .bak, BitFlip)
        string rootA = Path.Combine(_sandbox, "DiagT5_TemplateA");
        string appDataA = Path.Combine(rootA, "AppData");
        string folderA = Path.Combine(rootA, "DocsA");
        Directory.CreateDirectory(appDataA);
        Directory.CreateDirectory(folderA);

        var rng = new Random(20261128);
        byte[] payloadA = new byte[150_000];
        rng.NextBytes(payloadA);
        File.WriteAllBytes(Path.Combine(folderA, "secret.bin"), payloadA);

        using (var mA = TestHelpers.NewManager(appDataA, rootA))
        {
            await Assert.ThrowsAsync<SimulatedPowerLossException>(() =>
                mA.ProtectFolderAsync(folderA, TestHelpers.DefaultPassword,
                    simulatePowerLossAfterPhase: ProtectionTransactionPhase.SettingsCommitted));
        }

        string stagedA = Directory.GetDirectories(rootA, "DocsA.fv_pending_delete_*").Single();
        string vaultIdA = stagedA.Split(".fv_pending_delete_").Last();
        string storeA = Path.Combine(appDataA, "Vaults", vaultIdA);
        var metaA = VaultManager.LoadVaultMetadataWithRecovery(storeA);
        byte[] mkA = VaultCrypto.TryUnwrapMasterKey(TestHelpers.DefaultPassword, metaA)!;
        Assert.NotNull(mkA);
        byte[] manifestKeyA = VaultCrypto.DeriveManifestKey(mkA, vaultIdA);
        VaultManager.SaveVaultMetadataAtomic(storeA, metaA, syncBackupToNewCommitted: true);
        var manifestA = VaultCrypto.LoadEncryptedManifest(Path.Combine(storeA, "manifest.enc"), manifestKeyA, vaultIdA);
        VaultCrypto.SaveEncryptedManifest(Path.Combine(storeA, "manifest.enc"), manifestA, manifestKeyA, vaultIdA);

        // Consume same Vault B random bytes as T5 before Mutate step so BitFlip RNG state matches T5 case 0
        byte[] discardB = new byte[150_000];
        rng.NextBytes(discardB);

        string templateMetaPath = Path.Combine(storeA, "vault.meta");
        byte[] templateMetaBytes = File.ReadAllBytes(templateMetaPath);
        string templateJson = Encoding.UTF8.GetString(templateMetaBytes);
        var templateParsed = VaultCrypto.ParseVaultMetadataStrict(templateMetaBytes);
        bool hasMacField = templateJson.Contains("\"MetadataMacBase64\"", StringComparison.Ordinal);

        string work = Path.Combine(_sandbox, "DiagT5_Work");
        CopyDirectory(rootA, work);
        string workStore = Path.Combine(work, "AppData", "Vaults", vaultIdA);
        string workPrimary = Path.Combine(workStore, "vault.meta");
        string workBackup = Path.Combine(workStore, "vault.meta.bak");
        File.Delete(workBackup);

        byte[] orig = File.ReadAllBytes(workPrimary);
        byte[] mutated = (byte[])orig.Clone();
        int flips = rng.Next(1, 5);
        var flipDescriptions = new List<string>(flips);
        for (int f = 0; f < flips; f++)
        {
            int pos = rng.Next(0, mutated.Length);
            byte before = mutated[pos];
            byte mask = (byte)(1 << rng.Next(0, 8));
            mutated[pos] ^= mask;
            string field = DescribeJsonFieldAtOffset(orig, pos);
            flipDescriptions.Add($"offset={pos}(0x{before:X2}->0x{mutated[pos]:X2}, field={field})");
        }
        File.WriteAllBytes(workPrimary, mutated);

        string cryptoBranch = ProbeMetadataBranch(mutated, workStore);
        ReviewReport.Line(_out,
            $"2A-25 T5-case0 template: FormatVersion={templateParsed.FormatVersion}, HasMetadataMac={hasMacField}, Len={orig.Length}; " +
            $"flips={flips} [{string.Join("; ", flipDescriptions)}]; DirectProbe={cryptoBranch}");

        using (var mWork = TestHelpers.NewManager(Path.Combine(work, "AppData"), work))
        {
            var pending = Assert.Single(mWork.PendingRecoveries);
            bool dirMatchesWork = string.Equals(
                Path.GetFullPath(pending.VaultStoreDir.TrimEnd('\\')),
                Path.GetFullPath(workStore.TrimEnd('\\')),
                StringComparison.OrdinalIgnoreCase);
            ReviewReport.Line(_out,
                $"2A-25 T5-case0 recovery paths: PendingVaultStoreMatchesWork={dirMatchesWork}, " +
                $"PendingVaultStore='{pending.VaultStoreDir}', WorkStore='{workStore}'");
            Assert.True(dirMatchesWork, "PendingPostCommitVerification must resolve to the active AppData VaultStoreDir, not a stale copied path.");

            bool ok = false;
            Exception? recEx = await Record.ExceptionAsync(async () =>
                ok = await mWork.CompletePendingPostCommitRecoveryAsync(pending, TestHelpers.DefaultPassword));
            Assert.True(recEx != null || !ok, $"Expected BitFlip metadata recovery rejection, got ok={ok}.");
        }

        CryptographicOperations.ZeroMemory(mkA);
        CryptographicOperations.ZeroMemory(manifestKeyA);

        // Part B: 2A-14 subcase branch probe + System.Text.Json '+' escaping check on SaltBase64
        string subB = Path.Combine(_sandbox, "Diag2A14");
        string subAppData = Path.Combine(subB, "AppData");
        string subVault = Path.Combine(subB, "Vault");
        Directory.CreateDirectory(subAppData);
        Directory.CreateDirectory(subVault);
        using var mB = TestHelpers.NewManager(subAppData, subB);
        var vmB = await mB.ProtectFolderAsync(subVault, TestHelpers.DefaultPassword);
        string metaPathB = Path.Combine(vmB.VaultStoreDirectory, "vault.meta");
        string bakPathB = Path.Combine(vmB.VaultStoreDirectory, "vault.meta.bak");
        byte[] cleanB = File.ReadAllBytes(metaPathB);
        string cleanJsonB = Encoding.UTF8.GetString(cleanB);
        File.Delete(bakPathB);

        VaultMetadata parsedB = VaultCrypto.ParseVaultMetadataStrict(cleanB);
        bool saltContainsPlus = parsedB.SaltBase64.Contains('+', StringComparison.Ordinal);
        bool saltMatchNaiveReplace = cleanJsonB.Contains(parsedB.SaltBase64, StringComparison.Ordinal);

        const string b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        char badSaltB = b64Alphabet[b64Alphabet.IndexOf(parsedB.SaltBase64[^2]) ^ 1];
        string flippedSaltNaive = cleanJsonB.Replace(parsedB.SaltBase64, parsedB.SaltBase64[..^2] + badSaltB + "=");
        string flippedSaltRegex = System.Text.RegularExpressions.Regex.Replace(
            cleanJsonB,
            "(\"SaltBase64\":\\s*\")([^\"]+)(\")",
            mSalt => mSalt.Groups[1].Value + parsedB.SaltBase64[..^2] + badSaltB + "=" + mSalt.Groups[3].Value);

        string branchNaive = ProbeMetadataBranch(Encoding.UTF8.GetBytes(flippedSaltNaive), vmB.VaultStoreDirectory);
        string branchRegex = ProbeMetadataBranch(Encoding.UTF8.GetBytes(flippedSaltRegex), vmB.VaultStoreDirectory);

        int pathIdxB = cleanJsonB.IndexOf("\"OriginalFolderPath\":", StringComparison.Ordinal);
        int pathLineEndB = cleanJsonB.IndexOf('\n', pathIdxB);
        int vaultWordPosB = cleanJsonB.LastIndexOf("Vault", pathLineEndB, pathLineEndB - pathIdxB, StringComparison.Ordinal);
        byte[] caseFlippedB = (byte[])cleanB.Clone();
        caseFlippedB[vaultWordPosB] ^= 0x20;
        string branchCasePath = ProbeMetadataBranch(caseFlippedB, vmB.VaultStoreDirectory);

        int macPropB = cleanJsonB.IndexOf("\"MetadataMacBase64\": \"", StringComparison.Ordinal);
        byte[] macFlippedB = (byte[])cleanB.Clone();
        macFlippedB[macPropB + 23] ^= 0x01;
        string branchMacFlip = ProbeMetadataBranch(macFlippedB, vmB.VaultStoreDirectory);

        int createdIdxB = cleanJsonB.IndexOf("\"CreatedUtc\": \"", StringComparison.Ordinal);
        byte[] tsFlippedB = (byte[])cleanB.Clone();
        tsFlippedB[createdIdxB + 20] ^= 0x01;
        string branchCreatedFlip = ProbeMetadataBranch(tsFlippedB, vmB.VaultStoreDirectory);

        ReviewReport.Line(_out,
            $"2A-25 2A-14 probes: SaltHasPlus={saltContainsPlus}, NaiveReplaceMatched={saltMatchNaiveReplace}, " +
            $"SaltNaiveBranch={branchNaive}, SaltRegexBranch={branchRegex}, PathCaseFlipBranch={branchCasePath}, " +
            $"MacFlipBranch={branchMacFlip}, CreatedUtcFlipBranch={branchCreatedFlip}");

        Assert.StartsWith("Exception:CryptographicException", branchRegex);
        Assert.StartsWith("Exception:CryptographicException", branchCasePath);
        Assert.StartsWith("Exception:CryptographicException", branchMacFlip);
        Assert.StartsWith("Exception:CryptographicException", branchCreatedFlip);
    }

    private static string DescribeJsonFieldAtOffset(byte[] rawBytes, int offset)
    {
        string text = Encoding.UTF8.GetString(rawBytes);
        int safePos = Math.Clamp(offset, 0, Math.Max(0, text.Length - 1));
        int lineStart = text.LastIndexOf('\n', safePos);
        int lineEnd = text.IndexOf('\n', safePos);
        if (lineStart < 0) lineStart = 0; else lineStart++;
        if (lineEnd < 0) lineEnd = text.Length;
        string line = text[lineStart..lineEnd].Trim();
        int colon = line.IndexOf(':');
        return colon > 0 ? line[..colon].Trim().Trim('"') : (string.IsNullOrEmpty(line) ? "(whitespace)" : line);
    }

    private static string ProbeMetadataBranch(byte[] candidateBytes, string storeDir)
    {
        string metaPath = Path.Combine(storeDir, "vault.meta");
        byte[] saved = File.ReadAllBytes(metaPath);
        try
        {
            byte[]? rawMk = VaultCrypto.TryUnwrapAndAuthenticateMetadata(
                TestHelpers.DefaultPassword, candidateBytes, out VaultMetadata parsedMeta, out bool needsLegacy);
            if (rawMk == null)
                return $"Direct:Null(FV={parsedMeta.FormatVersion})";
            CryptographicOperations.ZeroMemory(rawMk);

            File.WriteAllBytes(metaPath, candidateBytes);
            try
            {
                byte[]? verified = VaultManager.UnwrapAndVerifyVaultMetadata(
                    storeDir, TestHelpers.DefaultPassword, false, null, out _);
                if (verified == null)
                    return "Unwrap:Null";
                CryptographicOperations.ZeroMemory(verified);
                return needsLegacy ? "Unwrap:LegacyOk" : "Unwrap:MacOk";
            }
            catch (Exception ex)
            {
                return $"Unwrap:{ex.GetType().Name}({ex.Message})";
            }
        }
        catch (Exception ex)
        {
            return $"Exception:{ex.GetType().Name}({ex.Message})";
        }
        finally
        {
            File.WriteAllBytes(metaPath, saved);
        }
    }

    private static void CopyDirectory(string sourceDir, string destDir)
    {
        Directory.CreateDirectory(destDir);
        foreach (string file in Directory.GetFiles(sourceDir))
        {
            string destFile = Path.Combine(destDir, Path.GetFileName(file));
            for (int attempt = 0; attempt < 20; attempt++)
            {
                try
                {
                    File.Copy(file, destFile, overwrite: true);
                    break;
                }
                catch (IOException) when (attempt < 19)
                {
                    Thread.Sleep(50);
                }
            }
        }
        foreach (string sub in Directory.GetDirectories(sourceDir))
            CopyDirectory(sub, Path.Combine(destDir, Path.GetFileName(sub)));
    }
}

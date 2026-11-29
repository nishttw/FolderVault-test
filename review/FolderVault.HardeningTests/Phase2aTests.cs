using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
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
        byte[] payload = new byte[fileSize];
        new Random(202602).NextBytes(payload);
        string expectedHash = Convert.ToHexString(SHA256.HashData(payload));

        var sw = Stopwatch.StartNew();
        for (int i = 0; i < fileCount; i++)
        {
            byte[] data = (byte[])payload.Clone();
            data[0] = (byte)(i & 0xFF);
            data[1] = (byte)((i >> 8) & 0xFF);
            File.WriteAllBytes(Path.Combine(_vaultFolder, $"f_{i:D4}.bin"), data);
        }
        sw.Stop();

        double filesPerSec = fileCount / Math.Max(0.001, sw.Elapsed.TotalSeconds);
        ReviewReport.Line(_out, $"2A-2 unlocked vault 5,000 x 1 KB: {sw.Elapsed.TotalSeconds:F2} s ({filesPerSec:F0} files/s)");
        Assert.True(filesPerSec >= 200.0, $"Expected >= 200 files/s, measured {filesPerSec:F1} files/s.");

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

            // Wait up to 950 ms (< 1 s crash rule) for group commit to flush batch_*.wal AND commit manifest.enc.
            string gcwalLiveDir = VaultGroupJournal.GetJournalDirectory(storeDir);
            string liveManifest = Path.Combine(storeDir, "manifest.enc");
            DateTime writeDoneUtc = DateTime.UtcNow;
            var waitSw = Stopwatch.StartNew();
            while (waitSw.ElapsedMilliseconds < 950)
            {
                if (Directory.Exists(gcwalLiveDir))
                {
                    string? walFile = Directory.GetFiles(gcwalLiveDir, "batch_*.wal").FirstOrDefault();
                    if (walFile != null &&
                        !File.Exists(liveManifest + ".tmp") &&
                        File.GetLastWriteTimeUtc(liveManifest) >= File.GetLastWriteTimeUtc(walFile) &&
                        File.GetLastWriteTimeUtc(liveManifest) >= writeDoneUtc.AddSeconds(-1))
                    {
                        break;
                    }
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

        // Non-canonical base64 padding bit flip in SaltBase64
        VaultMetadata parsed = VaultCrypto.ParseVaultMetadataStrict(cleanRaw);
        char lastSalt = parsed.SaltBase64[^2];
        char badSalt = lastSalt == 'A' ? 'B' : 'A';
        string flippedSaltJson = cleanJson.Replace(parsed.SaltBase64, parsed.SaltBase64[..^2] + badSalt + "=");
        File.WriteAllBytes(metaPath, Encoding.UTF8.GetBytes(flippedSaltJson));
        Assert.Throws<CryptographicException>(() =>
            VaultManager.UnwrapAndVerifyVaultMetadata(
                vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _));

        // Flip 1 bit in OriginalFolderPath casing (upper/lower unchanged in AAD, caught by full-file MAC)
        int pathIdx = cleanJson.IndexOf("\"OriginalFolderPath\":", StringComparison.Ordinal);
        int quoteValStart = cleanJson.IndexOf(':', pathIdx) + 3;
        byte[] caseFlipped = (byte[])cleanRaw.Clone();
        // Flip case on last folder segment ASCII letter ('t' -> 'T' in Vault)
        int vaultWordPos = cleanJson.LastIndexOf("Vault", StringComparison.Ordinal);
        caseFlipped[vaultWordPos] ^= 0x20;
        File.WriteAllBytes(metaPath, caseFlipped);
        Assert.Throws<CryptographicException>(() =>
            VaultManager.UnwrapAndVerifyVaultMetadata(
                vm.VaultStoreDirectory, TestHelpers.DefaultPassword, false, null, out _));

        // Flip 1 bit inside MetadataMacBase64
        byte[] macFlipped = (byte[])cleanRaw.Clone();
        int macProp = cleanJson.IndexOf("\"MetadataMacBase64\": \"", StringComparison.Ordinal);
        macFlipped[macProp + 23] ^= 0x01;
        File.WriteAllBytes(metaPath, macFlipped);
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

        // Legacy vault without MetadataMacBase64 upgrades on first unlock and notifies user once
        string legacyJson = System.Text.RegularExpressions.Regex.Replace(
            cleanJson, @",\s*""MetadataMacBase64"":\s*""[^""]+""", string.Empty);
        File.Delete(bakPath);
        File.WriteAllBytes(metaPath, Encoding.UTF8.GetBytes(legacyJson));
        notices.Clear();
        byte[]? legacyMk = VaultManager.UnwrapAndVerifyVaultMetadata(
            vm.VaultStoreDirectory, TestHelpers.DefaultPassword, true, notices.Add, out VaultMetadata upgraded);
        Assert.NotNull(legacyMk);
        CryptographicOperations.ZeroMemory(legacyMk!);
        Assert.False(string.IsNullOrEmpty(upgraded.MetadataMacBase64));
        Assert.Contains(notices, n => n.Contains("MAC", StringComparison.OrdinalIgnoreCase));
    }

    private static void CopyDirectory(string sourceDir, string destDir)
    {
        Directory.CreateDirectory(destDir);
        foreach (string file in Directory.GetFiles(sourceDir))
            File.Copy(file, Path.Combine(destDir, Path.GetFileName(file)), overwrite: true);
        foreach (string sub in Directory.GetDirectories(sourceDir))
            CopyDirectory(sub, Path.Combine(destDir, Path.GetFileName(sub)));
    }
}

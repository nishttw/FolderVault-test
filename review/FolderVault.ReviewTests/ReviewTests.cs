using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FolderVault.Crypto;
using FolderVault.FileSystem;
using FolderVault.Models;
using FolderVault.Services;
using Xunit;
using Xunit.Abstractions;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace FolderVault.ReviewTests;

/// <summary>Writes each finding to the test log and, in CI, to a Markdown report.</summary>
internal static class Report
{
    private static readonly object Gate = new();

    public static void Line(ITestOutputHelper output, string text)
    {
        output.WriteLine(text);
        string? path = Environment.GetEnvironmentVariable("REVIEW_REPORT");
        if (string.IsNullOrEmpty(path)) return;
        lock (Gate) File.AppendAllText(path, "- " + text + Environment.NewLine);
    }
}

/// <summary>
/// Extra tests for the problems found in the code review (P1-P8).
/// A failing test means the problem was reproduced.
/// </summary>
public sealed class ReviewTests : IDisposable
{
    private static readonly byte[] Pw = Encoding.UTF8.GetBytes("Review#Test2026");

    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;
    private readonly string _appData;

    public ReviewTests(ITestOutputHelper output)
    {
        _out = output;
        _sandbox = Path.Combine(Path.GetTempPath(), "FVReview_" + Guid.NewGuid().ToString("N"));
        _appData = Path.Combine(_sandbox, "AppData");
        Directory.CreateDirectory(_appData);
    }

    private VaultManager NewManager() =>
        new(_appData, enableInactivityTimer: false, additionalRecoverySearchRoots: new[] { _sandbox });

    private void Log(string text) => Report.Line(_out, text);

    private static string Describe(Exception? ex) =>
        ex == null ? "none" : $"{ex.GetType().Name}: {ex.Message}";

    // P1: a junction inside the protected folder must not lead to changes outside it.
    [Fact]
    public async Task P1_Junction_InsideFolder_DoesNotTouchFilesOutside()
    {
        string outside = Path.Combine(_sandbox, "Outside");
        Directory.CreateDirectory(outside);
        string outsideFile = Path.Combine(outside, "important.txt");
        File.WriteAllText(outsideFile, "keep me");

        string target = Path.Combine(_sandbox, "Target");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "a.txt"), "a");
        string link = Path.Combine(target, "link");
        RunCmd($"mklink /J \"{link}\" \"{outside}\"");
        Assert.True(Directory.Exists(link), "Setup failed: the junction was not created.");

        string? status = null;
        Exception? ex;
        using (var m = NewManager())
        {
            m.StatusMessage += s => status = s;
            ex = await Record.ExceptionAsync(() => m.ProtectFolderAsync(target, Pw));
        }

        bool exists = File.Exists(outsideFile);
        string content = exists ? SafeReadText(outsideFile) : "(missing)";
        Log($"P1 junction: protect error = {Describe(ex)}; app said: {status ?? "(nothing)"}");
        Log($"P1 junction: file OUTSIDE the folder exists = {exists}, content = '{content}'");

        Assert.True(exists && content == "keep me",
            "PROBLEM REPRODUCED: protecting a folder changed or deleted a file outside it through a junction.");
    }

    // P2: speed of protecting, writing and creating many files (measurement only).
    [Fact]
    public async Task P2_Speed_ProtectWriteAndManyFiles()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out string winFspVersion), "WinFsp is not installed.");
        Log($"P2 WinFsp version: {winFspVersion}");

        string plain = Path.Combine(_sandbox, "Plain");
        Directory.CreateDirectory(plain);
        var (plainMBps, _) = WriteBigFile(Path.Combine(plain, "big.bin"), 256);
        Log($"P2 baseline, normal folder: 256 MB written at {plainMBps:F1} MB/s");
        string plainMany = Path.Combine(plain, "many");
        Directory.CreateDirectory(plainMany);
        CreateSmallFiles(plainMany, 5000, TimeSpan.FromMinutes(5), "P2 baseline, normal folder, 1 KB files");

        string folder = Path.Combine(_sandbox, "ProtectMe");
        Directory.CreateDirectory(folder);
        WriteBigFile(Path.Combine(folder, "big.bin"), 256);

        using var m = NewManager();
        var sw = Stopwatch.StartNew();
        var vm = await m.ProtectFolderAsync(folder, Pw);
        sw.Stop();
        Log($"P2 protect a folder holding one 256 MB file: {sw.Elapsed.TotalSeconds:F1} s ({256 / sw.Elapsed.TotalSeconds:F1} MB/s)");

        sw.Restart();
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, Pw, openInExplorer: false));
        sw.Stop();
        Log($"P2 unlock (password check + mount): {sw.Elapsed.TotalSeconds:F1} s");

        string big2 = Path.Combine(folder, "big2.bin");
        var (vaultMBps, writtenHash) = WriteBigFile(big2, 256);
        Log($"P2 unlocked vault: 256 MB written at {vaultMBps:F1} MB/s");

        sw.Restart();
        byte[] readHash;
        using (var fs = new FileStream(big2, FileMode.Open, FileAccess.Read))
            readHash = SHA256.HashData(fs);
        sw.Stop();
        bool same = readHash.AsSpan().SequenceEqual(writtenHash);
        Log($"P2 unlocked vault: 256 MB read back at {256 / sw.Elapsed.TotalSeconds:F1} MB/s, identical = {same}");

        string many = Path.Combine(folder, "many");
        Directory.CreateDirectory(many);
        CreateSmallFiles(many, 5000, TimeSpan.FromMinutes(20), "P2 unlocked vault, 1 KB files");

        var lockResult = m.TryLockVault(vm.VaultId, force: true, out _);
        Log($"P2 lock at the end: {lockResult}");

        Assert.True(same, "Data read back from the vault did not match what was written.");
    }

    // P3: growing a file to 3 GB in one step.
    [Fact]
    public void P3_ExtendFileTo3GB_InOneStep_Works()
    {
        string blobDir = Path.Combine(_sandbox, "blobs");
        Directory.CreateDirectory(blobDir);
        byte[] contentRootKey = RandomNumberGenerator.GetBytes(32);
        Guid blobId = Guid.NewGuid();
        long target = 3L * 1024 * 1024 * 1024;

        var sw = Stopwatch.StartNew();
        Exception? ex;
        long lengthAfter;
        using (var store = ChunkedFileStore.CreateNew(Path.Combine(blobDir, blobId.ToString("N") + ".fvb"), blobId, contentRootKey))
        {
            ex = Record.Exception(() => store.SetLength(target));
            lengthAfter = store.LogicalLength;
        }
        sw.Stop();
        long peakMb = Process.GetCurrentProcess().PeakWorkingSet64 / (1024 * 1024);
        Log($"P3 grow a file to 3 GB in one step: error = {Describe(ex)}; length after = {lengthAfter:N0} bytes; " +
            $"time = {sw.Elapsed.TotalSeconds:F1} s; peak memory of the test process = {peakMb:N0} MB");

        Assert.True(ex == null && lengthAfter == target,
            "PROBLEM REPRODUCED: growing a file to 3 GB in one step failed.");
    }

    // P4: a damaged index must not silently drop the newest files.
    [Fact]
    public void P4_DamagedIndex_DoesNotSilentlyLoseNewestFiles()
    {
        string dir = Path.Combine(_sandbox, "manifest");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "manifest.enc");
        byte[] key = RandomNumberGenerator.GetBytes(32);
        const string vaultId = "reviewvault";

        var manifest = new VaultManifest();
        manifest.Entries["\\"] = new VaultEntry { VirtualPath = "\\", IsDirectory = true, FileIndex = 1 };
        VaultCrypto.SaveEncryptedManifest(path, manifest, key, vaultId);
        manifest.Entries["\\newest.txt"] = new VaultEntry { VirtualPath = "\\newest.txt", BlobId = Guid.NewGuid(), FileIndex = 2 };
        VaultCrypto.SaveEncryptedManifest(path, manifest, key, vaultId);

        byte[] raw = File.ReadAllBytes(path);
        raw[^1] ^= 0xFF;
        File.WriteAllBytes(path, raw);

        VaultManifest? loaded = null;
        Exception? ex = Record.Exception(() => loaded = VaultCrypto.LoadEncryptedManifest(path, key, vaultId));
        bool hasNewest = loaded?.Entries.ContainsKey("\\newest.txt") == true;
        Log($"P4 damaged index: error shown = {Describe(ex)}; newest file still listed = {hasNewest}");

        Assert.True(ex != null || hasNewest,
            "PROBLEM REPRODUCED: a damaged index silently loaded the older backup and the newest file disappeared without any error.");
    }

    // P5: a corrupted settings.json must not hide an existing vault.
    [Fact]
    public async Task P5_CorruptSettings_DoesNotHideVault()
    {
        string folder = Path.Combine(_sandbox, "Docs");
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, "a.txt"), "hello");
        using (var m1 = NewManager())
            await m1.ProtectFolderAsync(folder, Pw);

        File.WriteAllText(Path.Combine(_appData, "settings.json"), "{ not json");
        Directory.CreateDirectory(folder); // a new, unrelated folder with the same name

        using var m2 = NewManager();
        string archives = Path.Combine(_appData, "Archives");
        string[] archived = Directory.Exists(archives)
            ? Directory.GetDirectories(archives).Select(d => Path.GetFileName(d)!).ToArray()
            : Array.Empty<string>();
        Log($"P5 corrupted settings.json: vaults listed after restart = {m2.Vaults.Count}; Archives = [{string.Join(", ", archived)}]");

        Assert.True(m2.Vaults.Count == 1,
            "PROBLEM REPRODUCED: after settings.json was corrupted the vault vanished from the app (moved to Archives).");
    }

    // P6: if startup recovery cannot move a folder back, the app must still start.
    [Fact]
    public void P6_StartupRecovery_FailedMove_DoesNotCrashApp()
    {
        string vaultId = Guid.NewGuid().ToString("N");
        string original = Path.Combine(_sandbox, "Victim");
        string staged = original + ".fv_pending_delete_" + vaultId;
        Directory.CreateDirectory(staged);
        string heldFile = Path.Combine(staged, "open.txt");
        File.WriteAllText(heldFile, "in use");

        var txn = new ProtectionTransactionRecord
        {
            VaultId = vaultId,
            DisplayName = "Victim",
            OriginalFolderPath = original,
            StagedDeletePath = staged,
            StubPath = original + ShellIntegration.Extension,
            VaultStoreDir = Path.Combine(_appData, "Vaults", vaultId),
            Phase = ProtectionTransactionPhase.RenamedToStage
        };
        string txnDir = Path.Combine(_appData, "Transactions");
        Directory.CreateDirectory(txnDir);
        File.WriteAllBytes(Path.Combine(txnDir, vaultId + ".ptxn.json"), JsonSerializer.SerializeToUtf8Bytes(txn));

        Exception? ex;
        using (new FileStream(heldFile, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            ex = Record.Exception(() => { using var m = NewManager(); });
        }
        bool moveHappened = Directory.Exists(original);
        Log($"P6 startup recovery while a file in the folder is open: app start error = {Describe(ex)}; " +
            $"folder moved back = {moveHappened}" + (moveHappened ? " (the failing move could not be reproduced)" : ""));

        Assert.True(ex == null, "PROBLEM REPRODUCED: the app fails to start when startup recovery cannot move a folder back.");
    }

    // P7: locking right after a program closed its file must not report open files.
    [Fact]
    public async Task P7_LockRightAfterClosingAFile_IsNotBlocked()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");
        string folder = Path.Combine(_sandbox, "LockTest");
        Directory.CreateDirectory(folder);
        using var m = NewManager();
        var vm = await m.ProtectFolderAsync(folder, Pw);

        const int rounds = 20;
        int blocked = 0;
        var waits = new List<double>();
        for (int i = 0; i < rounds; i++)
        {
            Assert.True(await m.UnlockVaultAsync(vm.VaultId, Pw, openInExplorer: false));
            string note = Path.Combine(folder, $"note{i}.txt");
            File.WriteAllText(note, "draft");
            _ = File.ReadAllText(note);

            if (m.TryLockVault(vm.VaultId, force: false, out _) == LockAttemptResult.BlockedByOpenHandles)
            {
                blocked++;
                var sw = Stopwatch.StartNew();
                while (sw.Elapsed < TimeSpan.FromSeconds(10) &&
                       m.TryLockVault(vm.VaultId, force: false, out _) == LockAttemptResult.BlockedByOpenHandles)
                {
                    await Task.Delay(50);
                }
                waits.Add(sw.Elapsed.TotalMilliseconds);
                if (vm.IsUnlocked) m.TryLockVault(vm.VaultId, force: true, out _);
            }
        }

        string waitText = waits.Count == 0 ? "" : $"; time until it could lock: {string.Join(", ", waits.Select(w => $"{w:F0} ms"))}";
        Log($"P7 lock right after closing a file: blocked by 'open files' in {blocked} of {rounds} rounds{waitText}");

        Assert.True(blocked == 0, "PROBLEM REPRODUCED: locking reported open files although every file had been closed.");
    }

    // P8: a read-only file inside the folder.
    [Fact]
    public async Task P8_ReadOnlyFile_CanBeProtected()
    {
        string folder = Path.Combine(_sandbox, "ReadOnly");
        Directory.CreateDirectory(folder);
        string file = Path.Combine(folder, "readonly.txt");
        File.WriteAllText(file, "read only");
        File.SetAttributes(file, FileAttributes.ReadOnly);

        Exception? ex;
        using (var m = NewManager())
            ex = await Record.ExceptionAsync(() => m.ProtectFolderAsync(folder, Pw));
        Log($"P8 folder with a read-only file: protect error = {Describe(ex)}; original file still there = {File.Exists(file)}");

        Assert.True(ex == null, "PROBLEM REPRODUCED: a folder containing a read-only file cannot be protected.");
    }

    private (double MBps, byte[] Sha256) WriteBigFile(string path, int megabytes)
    {
        byte[] buf = new byte[1024 * 1024];
        RandomNumberGenerator.Fill(buf);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var sw = Stopwatch.StartNew();
        using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 1))
        {
            for (int i = 0; i < megabytes; i++)
            {
                fs.Write(buf, 0, buf.Length);
                sha.AppendData(buf);
            }
            fs.Flush(flushToDisk: true);
        }
        sw.Stop();
        return (megabytes / sw.Elapsed.TotalSeconds, sha.GetHashAndReset());
    }

    private void CreateSmallFiles(string dir, int max, TimeSpan cap, string label)
    {
        byte[] data = new byte[1024];
        var total = Stopwatch.StartNew();
        var batch = Stopwatch.StartNew();
        int made = 0;
        while (made < max && total.Elapsed < cap)
        {
            File.WriteAllBytes(Path.Combine(dir, $"f{made:D5}.txt"), data);
            made++;
            if (made % 1000 == 0)
            {
                Log($"{label}: files {made - 999}-{made} at {1000 / batch.Elapsed.TotalSeconds:F1} files/s");
                batch.Restart();
            }
        }
        string capped = made < max ? $" (stopped at the {cap.TotalMinutes:F0}-minute limit)" : "";
        Log($"{label}: {made} files in {total.Elapsed.TotalSeconds:F1} s, {made / total.Elapsed.TotalSeconds:F1} files/s overall{capped}");
    }

    private static string SafeReadText(string path)
    {
        try { return File.ReadAllText(path); }
        catch (Exception ex) { return $"(unreadable: {ex.GetType().Name})"; }
    }

    private static void RunCmd(string arguments)
    {
        var psi = new ProcessStartInfo("cmd.exe", "/c " + arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var p = Process.Start(psi)!;
        p.StandardOutput.ReadToEnd();
        p.StandardError.ReadToEnd();
        p.WaitForExit(30000);
    }

    public void Dispose()
    {
        try
        {
            if (!Directory.Exists(_sandbox)) return;
            foreach (string f in Directory.EnumerateFiles(_sandbox, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }))
            {
                try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
            }
            Directory.Delete(_sandbox, recursive: true);
        }
        catch { }
    }
}

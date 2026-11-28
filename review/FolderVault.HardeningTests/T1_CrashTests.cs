using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using FolderVault.FileSystem;
using FolderVault.Models;
using FolderVault.Services;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

public sealed class T1_CrashTests : IDisposable
{
    private const string PlainPassword = "Hardening#Test2026";
    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;

    public T1_CrashTests(ITestOutputHelper output)
    {
        _out = output;
        _sandbox = Path.Combine(Path.GetTempPath(), "FVHardeningT1_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_sandbox);
    }

    [Fact]
    public async Task T1_RealProcessCrash_ProtectAndWrite_PreservesDataAndRecoversCleanly()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string harnessExe = Path.Combine(AppContext.BaseDirectory, "FolderVault.CrashHarness.exe");
        Assert.True(File.Exists(harnessExe), $"CrashHarness not found at {harnessExe}");

        int seed = TestMode.GetSeed("FV_T1_SEED", 20261128);
        var rng = new Random(seed);
        bool isFull = TestMode.IsFull;
        int protectRounds = isFull ? 15 : 3;
        int writeRounds = isFull ? 15 : 2;

        Report.Line(_out, $"T1 start: mode={(isFull ? "full" : "quick")}, seed={seed}, protectRounds={protectRounds}, writeRounds={writeRounds}");

        for (int i = 0; i < protectRounds; i++)
        {
            await RunProtectKillRoundAsync(harnessExe, i, rng);
        }

        for (int i = 0; i < writeRounds; i++)
        {
            await RunWriteKillRoundAsync(harnessExe, i, rng, seed + 1000 + i);
        }
    }

    private async Task RunProtectKillRoundAsync(string harnessExe, int round, Random rng)
    {
        string iterRoot = Path.Combine(_sandbox, $"P_{round}");
        string appData = Path.Combine(iterRoot, "AppData");
        string target = Path.Combine(iterRoot, "Docs");
        string marker = Path.Combine(iterRoot, "marker.txt");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(target);

        var expectedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        CreateSeedTree(target, rng, expectedHashes, largeMb: 20);

        int delayMs = rng.Next(30, 500);
        var psi = new ProcessStartInfo(harnessExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("protect");
        psi.ArgumentList.Add(appData);
        psi.ArgumentList.Add(iterRoot);
        psi.ArgumentList.Add(target);
        psi.ArgumentList.Add(PlainPassword);
        psi.ArgumentList.Add(marker);

        bool killed = false;
        using (var proc = Process.Start(psi)!)
        {
            await WaitForReadyAsync(proc, "READY:PROTECT");
            await Task.Delay(delayMs);
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
                killed = true;
            }
            proc.WaitForExit(15_000);
        }

        string outcome;
        using var recovered = TestHelpers.NewManager(appData, iterRoot);
        var postCommit = recovered.PendingRecoveries
            .FirstOrDefault(p => p.Kind == PendingRecoveryKind.PendingPostCommitVerification);

        if (postCommit != null)
        {
            Assert.True(postCommit.StagedDeleteExists, $"Protect round {round}: staged folder missing on post-commit recovery.");
            VerifyTreeHashes(postCommit.StagedDeletePath, expectedHashes, $"Protect round {round} staged");
            bool ok = await recovered.CompletePendingPostCommitRecoveryAsync(postCommit, TestHelpers.DefaultPassword);
            Assert.True(ok, $"Protect round {round}: post-commit verification failed.");
            Assert.Single(recovered.Vaults);

            var (unprotOk, _) = await recovered.UnprotectVaultAsync(recovered.Vaults[0].VaultId, TestHelpers.DefaultPassword);
            Assert.True(unprotOk);
            VerifyTreeHashes(target, expectedHashes, $"Protect round {round} post-commit restored");
            outcome = "PostCommitVerified";
        }
        else if (recovered.Vaults.Count == 1)
        {
            var (unprotOk, _) = await recovered.UnprotectVaultAsync(recovered.Vaults[0].VaultId, TestHelpers.DefaultPassword);
            Assert.True(unprotOk);
            VerifyTreeHashes(target, expectedHashes, $"Protect round {round} completed vault restored");
            outcome = "CompletedBeforeKill";
        }
        else
        {
            Assert.True(Directory.Exists(target),
                $"Protect round {round}: neither vault nor restored original folder exists! Pending={recovered.PendingRecoveries.Count}");
            VerifyTreeHashes(target, expectedHashes, $"Protect round {round} pre-commit rolled back");
            outcome = "PreCommitRollback";
        }

        string detail = $"protect#{round} delay={delayMs}ms killed={killed} outcome={outcome}";
        Report.Line(_out, $"T1 {detail}");
        Report.SectionTableRow("T1", $"| Protect #{round} | {delayMs} ms | {killed} | {outcome} | Pass |");
    }

    private async Task RunWriteKillRoundAsync(string harnessExe, int round, Random rng, int iterSeed)
    {
        string iterRoot = Path.Combine(_sandbox, $"W_{round}");
        string appData = Path.Combine(iterRoot, "AppData");
        string target = Path.Combine(iterRoot, "VaultFolder");
        string logFile = Path.Combine(iterRoot, "write_log.txt");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(target);

        var seedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int s = 0; s < 3; s++)
        {
            string name = $"seed_{s:D2}.bin";
            byte[] data = new byte[16 * 1024];
            rng.NextBytes(data);
            File.WriteAllBytes(Path.Combine(target, name), data);
            seedHashes[name] = Convert.ToHexString(SHA256.HashData(data));
        }

        string vaultId;
        using (var setup = TestHelpers.NewManager(appData, iterRoot))
        {
            var vm = await setup.ProtectFolderAsync(target, TestHelpers.DefaultPassword);
            vaultId = vm.VaultId;
        }

        int delayMs = rng.Next(40, 800);
        var psi = new ProcessStartInfo(harnessExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("write");
        psi.ArgumentList.Add(appData);
        psi.ArgumentList.Add(iterRoot);
        psi.ArgumentList.Add(vaultId);
        psi.ArgumentList.Add(target);
        psi.ArgumentList.Add(PlainPassword);
        psi.ArgumentList.Add(logFile);
        psi.ArgumentList.Add(iterSeed.ToString());

        bool killed = false;
        using (var proc = Process.Start(psi)!)
        {
            await WaitForReadyAsync(proc, "READY:WRITE");
            await Task.Delay(delayMs);
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
                killed = true;
            }
            proc.WaitForExit(15_000);
        }

        // Allow WinFsp kernel driver brief time to tear down the terminated process's mount point.
        await Task.Delay(250);

        var committed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var inflight = new Dictionary<string, (string Sha, int Size)>(StringComparer.OrdinalIgnoreCase);
        if (File.Exists(logFile))
        {
            foreach (string line in File.ReadAllLines(logFile))
            {
                string[] parts = line.Split('|');
                if (parts.Length < 4) continue;
                string kind = parts[0];
                string name = parts[1];
                string sha = parts[2];
                int size = int.Parse(parts[3]);
                if (kind == "INFLIGHT")
                    inflight[name] = (sha, size);
                else if (kind == "COMMITTED")
                {
                    committed[name] = sha;
                    inflight.Remove(name);
                }
            }
        }

        Assert.True(committed.ContainsKey("committed_baseline.bin"),
            $"Write round {round}: baseline file was not logged before READY:WRITE.");

        using var recovered = TestHelpers.NewManager(appData, iterRoot);
        Assert.Single(recovered.Vaults);

        bool unlocked = false;
        for (int attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                unlocked = await recovered.UnlockVaultAsync(vaultId, TestHelpers.DefaultPassword, openInExplorer: false);
                if (unlocked) break;
            }
            catch (IOException) when (attempt < 9)
            {
                await Task.Delay(300);
            }
        }
        Assert.True(unlocked, $"Write round {round}: failed to unlock after process kill.");

        foreach (var (seedName, expectedSha) in seedHashes)
        {
            string p = Path.Combine(target, seedName);
            Assert.True(File.Exists(p), $"Write round {round}: seed file '{seedName}' disappeared.");
            Assert.Equal(expectedSha, TestHelpers.Sha256Hex(p));
        }

        foreach (var (name, expectedSha) in committed)
        {
            string p = Path.Combine(target, name);
            Assert.True(File.Exists(p), $"Write round {round}: committed file '{name}' lost after crash.");
            Assert.Equal(expectedSha, TestHelpers.Sha256Hex(p));
        }

        int inflightPresent = 0;
        foreach (var (name, info) in inflight)
        {
            string p = Path.Combine(target, name);
            if (!File.Exists(p)) continue;
            inflightPresent++;

            byte[] actual = File.ReadAllBytes(p);
            Assert.True(actual.Length <= info.Size,
                $"Write round {round}: inflight '{name}' grew beyond target size ({actual.Length} > {info.Size}).");
            byte[] expectedFull = CrashHarness.Program.GenerateDeterministicPayload(iterSeed, name, info.Size);
            Assert.True(actual.AsSpan().SequenceEqual(expectedFull.AsSpan(0, actual.Length)),
                $"Write round {round}: inflight '{name}' returned corrupted or mismatched bytes (len={actual.Length}).");
        }

        Assert.Equal(LockAttemptResult.Locked, recovered.TryLockVault(vaultId, force: true, out _));

        string detail = $"write#{round} delay={delayMs}ms killed={killed} committed={committed.Count} inflightPresent={inflightPresent}";
        Report.Line(_out, $"T1 {detail}");
        Report.SectionTableRow("T1", $"| Write #{round} | {delayMs} ms | {killed} | committed={committed.Count}, inflightOk={inflightPresent} | Pass |");
    }

    private static async Task WaitForReadyAsync(Process proc, string marker)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(30))
        {
            string? line = await proc.StandardOutput.ReadLineAsync();
            if (line == null) break;
            if (line.Trim() == marker) return;
        }
        if (!proc.HasExited)
            throw new TimeoutException($"Timed out waiting for CrashHarness marker '{marker}'.");
        string stderr = await proc.StandardError.ReadToEndAsync();
        throw new InvalidOperationException($"CrashHarness exited early ({proc.ExitCode}): {stderr}");
    }

    private static void CreateSeedTree(string root, Random rng, Dictionary<string, string> hashes, int largeMb)
    {
        byte[] large = new byte[largeMb * 1024 * 1024];
        rng.NextBytes(large);
        string largePath = Path.Combine(root, "big_seed.bin");
        File.WriteAllBytes(largePath, large);
        hashes["big_seed.bin"] = Convert.ToHexString(SHA256.HashData(large));

        string sub = Path.Combine(root, "sub");
        Directory.CreateDirectory(sub);
        for (int i = 0; i < 10; i++)
        {
            string rel = Path.Combine("sub", $"f{i:D2}.dat");
            byte[] buf = new byte[1024 * (i + 1)];
            rng.NextBytes(buf);
            File.WriteAllBytes(Path.Combine(root, rel), buf);
            hashes[rel] = Convert.ToHexString(SHA256.HashData(buf));
        }
    }

    private static void VerifyTreeHashes(string rootDir, Dictionary<string, string> expectedHashes, string label)
    {
        foreach (var (rel, expectedSha) in expectedHashes)
        {
            string full = Path.Combine(rootDir, rel);
            Assert.True(File.Exists(full), $"{label}: missing file '{rel}'.");
            Assert.Equal(expectedSha, TestHelpers.Sha256Hex(full));
        }
    }

    public void Dispose() => TestHelpers.SafeDeleteDirectory(_sandbox);
}

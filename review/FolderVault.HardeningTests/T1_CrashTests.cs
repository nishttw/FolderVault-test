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
    private readonly List<Process> _spawnedProcesses = new();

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
        var delayRng = new Random(seed);
        var dataRng = new Random(unchecked(seed + 1));
        bool isFull = TestMode.IsFull;
        int protectRounds = isFull ? 15 : 4;
        int writeRounds = isFull ? 15 : 2;

        // Enforce a hard test-level budget well inside CI job limits so T1 never hits OperationCanceledException.
        TimeSpan totalBudget = TimeSpan.FromMinutes(isFull ? 18 : 6);
        TimeSpan safetyReserve = TimeSpan.FromSeconds(25);
        var testSw = Stopwatch.StartNew();

        Report.Line(_out,
            $"T1 start: mode={(isFull ? "full" : "quick")}, seed={seed}, protectRounds={protectRounds}, writeRounds={writeRounds}, timeBudgetSec={totalBudget.TotalSeconds:F0}");

        // Warm OS loader/JIT/Argon2id caches with a tiny folder before calibrating protect baseline.
        await WarmUpProtectHarnessAsync(harnessExe, RemainingBudget(totalBudget, testSw));
        double protectBaselineMs = await MeasureProtectBaselineAsync(harnessExe, dataRng, RemainingBudget(totalBudget, testSw));

        int protectExecuted = 0;
        int protectPostCommitCount = 0;
        for (int i = 0; i < protectRounds; i++)
        {
            if (RemainingBudget(totalBudget, testSw) <= safetyReserve)
            {
                Report.Line(_out, $"T1 time budget guard reached after protect round {i}/{protectRounds} ({testSw.Elapsed.TotalSeconds:F1}s).");
                break;
            }

            double frac = NextStratifiedFraction(delayRng, i, protectRounds, 0.05, 0.95);
            int delayMs = Math.Max(20, (int)Math.Round(protectBaselineMs * frac));
            string outcome = await RunProtectKillRoundAsync(harnessExe, i, delayMs, frac, dataRng, RemainingBudget(totalBudget, testSw));
            protectExecuted++;
            if (!string.Equals(outcome, "PreCommitRollback", StringComparison.Ordinal))
                protectPostCommitCount++;
        }

        // If variance/fast deletion placed all primary protect rounds before commit, probe the 85-99% window within budget.
        int extraProtectAttempt = 0;
        double[] lateBandMins = { 0.85, 0.90, 0.94, 0.98 };
        while (protectPostCommitCount == 0 && extraProtectAttempt < lateBandMins.Length && RemainingBudget(totalBudget, testSw) > safetyReserve)
        {
            double bandMin = lateBandMins[extraProtectAttempt];
            double bandMax = Math.Min(0.99, bandMin + 0.04);
            double frac = bandMin + delayRng.NextDouble() * (bandMax - bandMin);
            int delayMs = Math.Max(20, (int)Math.Round(protectBaselineMs * frac));
            int roundIdx = protectExecuted;
            string outcome = await RunProtectKillRoundAsync(harnessExe, roundIdx, delayMs, frac, dataRng, RemainingBudget(totalBudget, testSw));
            protectExecuted++;
            extraProtectAttempt++;
            if (!string.Equals(outcome, "PreCommitRollback", StringComparison.Ordinal))
                protectPostCommitCount++;
        }

        Assert.True(protectPostCommitCount >= 1,
            $"T1 expected at least one protect kill after commit point (non-PreCommitRollback), " +
            $"but all {protectExecuted} rounds rolled back pre-commit (baseline={protectBaselineMs:F0}ms).");

        int writeIterations = isFull ? 100 : 60;
        double writeBaselineMs = await MeasureWriteBaselineAsync(harnessExe, dataRng, writeIterations, RemainingBudget(totalBudget, testSw));
        Report.Line(_out, $"T1 baselines: protect={protectBaselineMs:F0}ms, write={writeBaselineMs:F0}ms (items={writeIterations})");

        int writeExecuted = 0;
        for (int i = 0; i < writeRounds; i++)
        {
            if (RemainingBudget(totalBudget, testSw) <= safetyReserve)
            {
                Report.Line(_out, $"T1 time budget guard reached after write round {i}/{writeRounds} ({testSw.Elapsed.TotalSeconds:F1}s).");
                break;
            }

            double frac = NextStratifiedFraction(delayRng, i, writeRounds, 0.05, 0.95);
            int delayMs = Math.Max(40, (int)Math.Round(writeBaselineMs * frac));
            await RunWriteKillRoundAsync(harnessExe, i, delayMs, frac, dataRng, unchecked(seed + 1000 + i), writeIterations, RemainingBudget(totalBudget, testSw));
            writeExecuted++;
        }

        Report.Line(_out,
            $"T1 completed in {testSw.Elapsed.TotalSeconds:F1}s (budget={totalBudget.TotalSeconds:F0}s): " +
            $"protect={protectExecuted} (postCommitOrDone={protectPostCommitCount}), write={writeExecuted}");
    }

    private static TimeSpan RemainingBudget(TimeSpan totalBudget, Stopwatch elapsed)
    {
        TimeSpan rem = totalBudget - elapsed.Elapsed;
        return rem > TimeSpan.Zero ? rem : TimeSpan.Zero;
    }

    private static double NextStratifiedFraction(Random rng, int index, int count, double overallMin, double overallMax)
    {
        double span = (overallMax - overallMin) / count;
        double min = overallMin + span * index;
        double max = min + span;
        return min + rng.NextDouble() * (max - min);
    }

    private Process StartTrackedHarness(ProcessStartInfo psi, out StringBuilder stderrCapture)
    {
        var err = new StringBuilder();
        var proc = Process.Start(psi)!;
        proc.ErrorDataReceived += (_, e) =>
        {
            if (e.Data == null) return;
            lock (err) err.AppendLine(e.Data);
        };
        proc.BeginErrorReadLine();
        lock (_spawnedProcesses)
            _spawnedProcesses.Add(proc);
        stderrCapture = err;
        return proc;
    }

    private static void TryKillProcessTree(Process proc)
    {
        try
        {
            if (!proc.HasExited)
                proc.Kill(entireProcessTree: true);
        }
        catch { }

        try { proc.WaitForExit(10_000); } catch { }
    }

    private async Task WarmUpProtectHarnessAsync(string harnessExe, TimeSpan remainingBudget)
    {
        string warmRoot = Path.Combine(_sandbox, "WarmP");
        string appData = Path.Combine(warmRoot, "AppData");
        string target = Path.Combine(warmRoot, "Docs");
        string marker = Path.Combine(warmRoot, "marker.txt");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(target);
        File.WriteAllBytes(Path.Combine(target, "warm.bin"), new byte[4096]);

        try
        {
            var psi = BuildProtectStartInfo(harnessExe, appData, warmRoot, target, marker);
            using var proc = StartTrackedHarness(psi, out var stderr);
            try
            {
                await WaitForMarkerAsync(proc, "READY:PROTECT", ClampTimeout(TimeSpan.FromSeconds(30), remainingBudget), stderr);
                await WaitForMarkerAsync(proc, "DONE:PROTECT", ClampTimeout(TimeSpan.FromSeconds(60), remainingBudget), stderr);
                proc.WaitForExit(15_000);
            }
            finally
            {
                TryKillProcessTree(proc);
            }
        }
        finally
        {
            TestHelpers.SafeDeleteDirectory(warmRoot);
        }
    }

    private async Task<double> MeasureProtectBaselineAsync(string harnessExe, Random rng, TimeSpan remainingBudget)
    {
        string calibRoot = Path.Combine(_sandbox, "CalibP");
        string appData = Path.Combine(calibRoot, "AppData");
        string target = Path.Combine(calibRoot, "Docs");
        string marker = Path.Combine(calibRoot, "marker.txt");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(target);

        var expectedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        CreateSeedTree(target, rng, expectedHashes, largeMb: 20);

        double elapsedMs;
        try
        {
            var psi = BuildProtectStartInfo(harnessExe, appData, calibRoot, target, marker);
            using var proc = StartTrackedHarness(psi, out var stderr);
            try
            {
                await WaitForMarkerAsync(proc, "READY:PROTECT", ClampTimeout(TimeSpan.FromSeconds(30), remainingBudget), stderr);
                var sw = Stopwatch.StartNew();
                await WaitForMarkerAsync(proc, "DONE:PROTECT", ClampTimeout(TimeSpan.FromSeconds(90), remainingBudget), stderr);
                sw.Stop();
                elapsedMs = Math.Max(100.0, sw.Elapsed.TotalMilliseconds);
                Assert.True(proc.WaitForExit(15_000), "Protect baseline harness did not exit cleanly.");
                Assert.Equal(0, proc.ExitCode);
            }
            finally
            {
                TryKillProcessTree(proc);
            }

            using var mgr = TestHelpers.NewManager(appData, calibRoot);
            Assert.Single(mgr.Vaults);
            var (unprotOk, _) = await mgr.UnprotectVaultAsync(mgr.Vaults[0].VaultId, TestHelpers.DefaultPassword);
            Assert.True(unprotOk, "Protect baseline unprotect failed.");
            VerifyTreeHashes(target, expectedHashes, "Protect baseline restored");
            Report.Line(_out, $"T1 protect calibration: {elapsedMs:F0} ms");
            return elapsedMs;
        }
        finally
        {
            TestHelpers.SafeDeleteDirectory(calibRoot);
        }
    }

    private async Task<double> MeasureWriteBaselineAsync(string harnessExe, Random rng, int writeIterations, TimeSpan remainingBudget)
    {
        string calibRoot = Path.Combine(_sandbox, "CalibW");
        string appData = Path.Combine(calibRoot, "AppData");
        string target = Path.Combine(calibRoot, "VaultFolder");
        string logFile = Path.Combine(calibRoot, "write_log.txt");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(target);

        for (int s = 0; s < 3; s++)
        {
            byte[] data = new byte[16 * 1024];
            rng.NextBytes(data);
            File.WriteAllBytes(Path.Combine(target, $"seed_{s:D2}.bin"), data);
        }

        string vaultId;
        using (var setup = TestHelpers.NewManager(appData, calibRoot))
        {
            var vm = await setup.ProtectFolderAsync(target, TestHelpers.DefaultPassword);
            vaultId = vm.VaultId;
        }

        double elapsedMs;
        try
        {
            var psi = BuildWriteStartInfo(harnessExe, appData, calibRoot, vaultId, target, logFile, 20261199, writeIterations);
            using var proc = StartTrackedHarness(psi, out var stderr);
            try
            {
                await WaitForMarkerAsync(proc, "READY:WRITE", ClampTimeout(TimeSpan.FromSeconds(30), remainingBudget), stderr);
                var sw = Stopwatch.StartNew();
                await WaitForMarkerAsync(proc, "DONE:WRITE", ClampTimeout(TimeSpan.FromSeconds(90), remainingBudget), stderr);
                sw.Stop();
                elapsedMs = Math.Max(200.0, sw.Elapsed.TotalMilliseconds);
                Assert.True(proc.WaitForExit(15_000), "Write baseline harness did not exit cleanly.");
                Assert.Equal(0, proc.ExitCode);
            }
            finally
            {
                TryKillProcessTree(proc);
            }

            Report.Line(_out, $"T1 write calibration: {elapsedMs:F0} ms");
            return elapsedMs;
        }
        finally
        {
            TestHelpers.SafeDeleteDirectory(calibRoot);
        }
    }

    private static ProcessStartInfo BuildProtectStartInfo(
        string harnessExe, string appData, string iterRoot, string target, string marker)
    {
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
        return psi;
    }

    private static ProcessStartInfo BuildWriteStartInfo(
        string harnessExe, string appData, string iterRoot, string vaultId, string target, string logFile, int iterSeed, int writeIterations)
    {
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
        psi.ArgumentList.Add(writeIterations.ToString());
        return psi;
    }

    private static TimeSpan ClampTimeout(TimeSpan preferred, TimeSpan remainingBudget)
    {
        if (remainingBudget <= TimeSpan.Zero)
            throw new TimeoutException("T1 exceeded its test time budget before waiting on child harness.");
        return preferred <= remainingBudget ? preferred : remainingBudget;
    }

    private async Task<string> RunProtectKillRoundAsync(
        string harnessExe, int round, int delayMs, double frac, Random rng, TimeSpan remainingBudget)
    {
        string iterRoot = Path.Combine(_sandbox, $"P_{round}");
        string appData = Path.Combine(iterRoot, "AppData");
        string target = Path.Combine(iterRoot, "Docs");
        string marker = Path.Combine(iterRoot, "marker.txt");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(target);

        var expectedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        CreateSeedTree(target, rng, expectedHashes, largeMb: 20);

        var psi = BuildProtectStartInfo(harnessExe, appData, iterRoot, target, marker);

        bool killed = false;
        using (var proc = StartTrackedHarness(psi, out var stderr))
        {
            try
            {
                await WaitForMarkerAsync(proc, "READY:PROTECT", ClampTimeout(TimeSpan.FromSeconds(30), remainingBudget), stderr);
                await Task.Delay(delayMs);
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    killed = true;
                }
                proc.WaitForExit(15_000);
            }
            finally
            {
                TryKillProcessTree(proc);
            }
        }

        string ptxnPhaseObserved = InspectTransactionPhases(appData);
        var stagedDirsBeforeRecovery = Directory.GetDirectories(iterRoot, "*.fv_pending_delete_*");
        string stagedListing = DescribeStagedListing(stagedDirsBeforeRecovery);

        Report.Line(_out,
            $"T1 protect#{round} paths: iterRoot='{iterRoot}', target='{target}', appData='{appData}'; " +
            $"ptxnPhase={ptxnPhaseObserved}; staged={stagedListing}");

        string outcome;
        using var recovered = TestHelpers.NewManager(appData, iterRoot);
        var postCommit = recovered.PendingRecoveries
            .FirstOrDefault(p => p.Kind == PendingRecoveryKind.PendingPostCommitVerification);

        if (postCommit != null)
        {
            // After SettingsCommitted, BestEffortDelete shreds/deletes staged files one by one while the encrypted vault
            // is already 100% verified and committed; verify full recovery and unprotect of all original hashes.
            bool ok = await recovered.CompletePendingPostCommitRecoveryAsync(postCommit, TestHelpers.DefaultPassword);
            Assert.True(ok, $"Protect round {round}: post-commit verification failed.");
            Assert.False(Directory.Exists(postCommit.StagedDeletePath),
                $"Protect round {round}: staged folder was not cleaned up after post-commit verification.");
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

        string detail = $"protect#{round} delay={delayMs}ms ({frac * 100:F0}%) killed={killed} outcome={outcome}";
        Report.Line(_out, $"T1 {detail}");
        Report.SectionTableRow("T1", $"| Protect #{round} | {delayMs} ms ({frac * 100:F0}%) | {killed} | {outcome} | Pass |");
        return outcome;
    }

    private async Task RunWriteKillRoundAsync(
        string harnessExe, int round, int delayMs, double frac, Random rng, int iterSeed, int writeIterations, TimeSpan remainingBudget)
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

        var psi = BuildWriteStartInfo(harnessExe, appData, iterRoot, vaultId, target, logFile, iterSeed, writeIterations);

        bool killed = false;
        using (var proc = StartTrackedHarness(psi, out var stderr))
        {
            try
            {
                await WaitForMarkerAsync(proc, "READY:WRITE", ClampTimeout(TimeSpan.FromSeconds(30), remainingBudget), stderr);
                await Task.Delay(delayMs);
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    killed = true;
                }
                proc.WaitForExit(15_000);
            }
            finally
            {
                TryKillProcessTree(proc);
            }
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

        string detail = $"write#{round} delay={delayMs}ms ({frac * 100:F0}%) killed={killed} committed={committed.Count} inflightPresent={inflightPresent}";
        Report.Line(_out, $"T1 {detail}");
        Report.SectionTableRow("T1", $"| Write #{round} | {delayMs} ms ({frac * 100:F0}%) | {killed} | committed={committed.Count}, inflightOk={inflightPresent} | Pass |");
    }

    private static async Task WaitForMarkerAsync(Process proc, string marker, TimeSpan timeout, StringBuilder stderrCapture)
    {
        using var cts = new CancellationTokenSource(timeout);
        while (!cts.IsCancellationRequested)
        {
            string? line;
            try
            {
                line = await proc.StandardOutput.ReadLineAsync(cts.Token);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                break;
            }
            if (line == null) break;
            if (line.Trim() == marker) return;
        }
        if (!proc.HasExited)
        {
            TryKillProcessTree(proc);
            throw new TimeoutException($"Timed out after {timeout.TotalSeconds:F1}s waiting for CrashHarness marker '{marker}'.");
        }
        try { proc.WaitForExit(5_000); } catch { }
        string stderr;
        lock (stderrCapture) stderr = stderrCapture.ToString();
        throw new InvalidOperationException($"CrashHarness exited early ({proc.ExitCode}) before '{marker}': {stderr}");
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

    private static string InspectTransactionPhases(string appData)
    {
        string txnDir = Path.Combine(appData, "Transactions");
        if (!Directory.Exists(txnDir))
            return "(none)";

        string[] files = Directory.GetFiles(txnDir, "*.ptxn.json");
        if (files.Length == 0)
            return "(none)";

        var parts = new List<string>(files.Length);
        foreach (string f in files)
        {
            try
            {
                var rec = System.Text.Json.JsonSerializer.Deserialize<ProtectionTransactionRecord>(File.ReadAllBytes(f));
                parts.Add($"{Path.GetFileName(f)}:{rec?.Phase.ToString() ?? "null"}");
            }
            catch (Exception ex)
            {
                parts.Add($"{Path.GetFileName(f)}:parseError({ex.GetType().Name})");
            }
        }
        return string.Join(", ", parts);
    }

    private static string DescribeStagedListing(string[] stagedDirs)
    {
        if (stagedDirs.Length == 0)
            return "(none)";

        var entries = new List<string>();
        foreach (string dir in stagedDirs)
        {
            try
            {
                string[] files = Directory.GetFiles(dir, "*", SearchOption.AllDirectories)
                    .Select(p => Path.GetRelativePath(dir, p))
                    .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                    .ToArray();
                entries.Add($"{Path.GetFileName(dir)}[{files.Length}: {string.Join(", ", files)}]");
            }
            catch (Exception ex)
            {
                entries.Add($"{Path.GetFileName(dir)}[error:{ex.GetType().Name}]");
            }
        }
        return string.Join("; ", entries);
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

    public void Dispose()
    {
        lock (_spawnedProcesses)
        {
            foreach (var proc in _spawnedProcesses)
            {
                TryKillProcessTree(proc);
                try { proc.Dispose(); } catch { }
            }
            _spawnedProcesses.Clear();
        }
        TestHelpers.SafeDeleteDirectory(_sandbox);
    }
}

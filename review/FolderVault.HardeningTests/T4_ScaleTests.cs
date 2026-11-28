using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using FolderVault.FileSystem;
using FolderVault.Services;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

[Trait("Category", "Scale")]
public sealed class T4_ScaleTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;

    public T4_ScaleTests(ITestOutputHelper output)
    {
        _out = output;
        string baseRoot = PickLargestNtfsRoot();
        _sandbox = Path.Combine(baseRoot, "FVHardeningT4_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_sandbox);
    }

    [Fact]
    public async Task T4_Scale_50000SmallFiles()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string appData = Path.Combine(_sandbox, "AppData50k");
        string folder = Path.Combine(_sandbox, "Small50k");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(folder);

        const int totalFiles = 50_000;
        var expected = new Dictionary<string, string>(totalFiles, StringComparer.OrdinalIgnoreCase);
        var rng = new Random(4001);
        byte[] buf = new byte[2048];

        for (int d = 0; d < 50; d++)
            Directory.CreateDirectory(Path.Combine(folder, $"d{d:D2}"));

        for (int i = 0; i < totalFiles; i++)
        {
            string rel = Path.Combine($"d{i % 50:D2}", $"f{i:D5}.dat");
            int len = 512 + (i % 1537);
            rng.NextBytes(buf.AsSpan(0, len));
            File.WriteAllBytes(Path.Combine(folder, rel), buf.AsSpan(0, len).ToArray());
            expected[rel] = Convert.ToHexString(SHA256.HashData(buf.AsSpan(0, len)));
        }

        using var m = TestHelpers.NewManager(appData, _sandbox);

        var sw = Stopwatch.StartNew();
        var vm = await m.ProtectFolderAsync(folder, TestHelpers.DefaultPassword);
        sw.Stop();
        double protectSec = sw.Elapsed.TotalSeconds;
        double protectFilesPerSec = totalFiles / protectSec;

        sw.Restart();
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        sw.Stop();
        double unlockSec = sw.Elapsed.TotalSeconds;

        // Measure creating 2,000 new 1 KB files in the unlocked vault
        const int liveWriteCount = 2_000;
        string liveDir = Path.Combine(folder, "live_add");
        Directory.CreateDirectory(liveDir);
        byte[] liveBuf = new byte[1024];
        sw.Restart();
        for (int i = 0; i < liveWriteCount; i++)
        {
            rng.NextBytes(liveBuf);
            string rel = Path.Combine("live_add", $"w{i:D4}.dat");
            File.WriteAllBytes(Path.Combine(folder, rel), liveBuf);
            expected[rel] = Convert.ToHexString(SHA256.HashData(liveBuf));
        }
        sw.Stop();
        double liveFilesPerSec = liveWriteCount / sw.Elapsed.TotalSeconds;

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        sw.Restart();
        var (ok, _) = await m.UnprotectVaultAsync(vm.VaultId, TestHelpers.DefaultPassword);
        sw.Stop();
        Assert.True(ok);
        double unprotectSec = sw.Elapsed.TotalSeconds;

        foreach (var (rel, sha) in expected)
        {
            string p = Path.Combine(folder, rel);
            Assert.True(File.Exists(p), $"Missing file after unprotect: {rel}");
            Assert.Equal(sha, TestHelpers.Sha256Hex(p));
        }

        string msg =
            $"T4 50,000 small files: protect={protectSec:F1} s ({protectFilesPerSec:F1} files/s), " +
            $"unlock={unlockSec:F2} s, liveWrite2k={liveFilesPerSec:F1} files/s, unprotect={unprotectSec:F1} s";
        Report.Line(_out, msg);
        Report.SectionTableRow("T4",
            $"| 50,000 small files | {protectSec:F1} s ({protectFilesPerSec:F1} files/s) | {unlockSec:F2} s | - / {liveFilesPerSec:F1} files/s | {unprotectSec:F1} s | All 52,000 SHA-256 match |");
    }

    [Fact]
    public async Task T4_Scale_10GBMixedFolder()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        var drive = new DriveInfo(Path.GetPathRoot(_sandbox)!);
        long freeGb = drive.AvailableFreeSpace / (1024L * 1024 * 1024);
        Report.Line(_out, $"T4 10 GB drive: {_sandbox} (free = {freeGb} GB)");
        Assert.True(drive.AvailableFreeSpace >= 22L * 1024 * 1024 * 1024,
            $"Insufficient free disk space on {drive.Name} for 10 GB protect/unprotect peak (~22 GB needed; available {freeGb} GB).");

        string appData = Path.Combine(_sandbox, "AppData10G");
        string folder = Path.Combine(_sandbox, "Mixed10G");
        Directory.CreateDirectory(appData);
        Directory.CreateDirectory(folder);

        var expected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        long totalBytes = 0;

        void AddGeneratedFile(string rel, long sizeBytes, int fileSeed)
        {
            string full = Path.Combine(folder, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            expected[rel] = WriteDeterministicFile(full, sizeBytes, fileSeed);
            totalBytes += sizeBytes;
        }

        // 2 x 2.5 GB + 4 x 1.0 GB + 20 x 50 MB + 250 x 64 KB ~= 10.015 GiB
        for (int i = 0; i < 2; i++)
            AddGeneratedFile($"huge_{i}.bin", 2560L * 1024 * 1024, 100 + i);
        for (int i = 0; i < 4; i++)
            AddGeneratedFile($"big_{i}.bin", 1024L * 1024 * 1024, 200 + i);
        for (int i = 0; i < 20; i++)
            AddGeneratedFile(Path.Combine("medium", $"med_{i:D2}.bin"), 50L * 1024 * 1024, 300 + i);
        for (int i = 0; i < 250; i++)
            AddGeneratedFile(Path.Combine("small", $"sm_{i:D3}.bin"), 64L * 1024, 400 + i);

        double totalMb = totalBytes / (1024.0 * 1024.0);

        using var m = TestHelpers.NewManager(appData, _sandbox);

        var sw = Stopwatch.StartNew();
        var vm = await m.ProtectFolderAsync(folder, TestHelpers.DefaultPassword);
        sw.Stop();
        double protectSec = sw.Elapsed.TotalSeconds;
        double protectMBps = totalMb / protectSec;

        sw.Restart();
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        sw.Stop();
        double unlockSec = sw.Elapsed.TotalSeconds;

        // Write a 512 MB file inside the unlocked vault and measure MB/s
        const long liveWriteBytes = 512L * 1024 * 1024;
        string liveRel = "unlocked_512mb.bin";
        string liveFull = Path.Combine(folder, liveRel);
        sw.Restart();
        expected[liveRel] = WriteDeterministicFile(liveFull, liveWriteBytes, 999);
        sw.Stop();
        double writeMBps = (liveWriteBytes / (1024.0 * 1024.0)) / sw.Elapsed.TotalSeconds;

        // Read back the 512 MB file and verify SHA-256
        Assert.Equal(expected[liveRel], TestHelpers.Sha256Hex(liveFull));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        sw.Restart();
        var (ok, _) = await m.UnprotectVaultAsync(vm.VaultId, TestHelpers.DefaultPassword);
        sw.Stop();
        Assert.True(ok);
        double unprotectSec = sw.Elapsed.TotalSeconds;
        double unprotectMBps = (totalMb + liveWriteBytes / (1024.0 * 1024.0)) / unprotectSec;

        foreach (var (rel, sha) in expected)
        {
            string p = Path.Combine(folder, rel);
            Assert.True(File.Exists(p), $"Missing file after 10 GB unprotect: {rel}");
            Assert.Equal(sha, TestHelpers.Sha256Hex(p));
        }

        string msg =
            $"T4 10 GB mixed ({totalMb:F0} MB): protect={protectSec:F1} s ({protectMBps:F1} MB/s), " +
            $"unlock={unlockSec:F2} s, liveWrite512MB={writeMBps:F1} MB/s, unprotect={unprotectSec:F1} s ({unprotectMBps:F1} MB/s)";
        Report.Line(_out, msg);
        Report.SectionTableRow("T4",
            $"| 10 GB mixed folder ({totalMb / 1024:F2} GiB) | {protectSec:F1} s ({protectMBps:F1} MB/s) | {unlockSec:F2} s | {writeMBps:F1} MB/s / - | {unprotectSec:F1} s ({unprotectMBps:F1} MB/s) | All SHA-256 match |");
    }

    private static string WriteDeterministicFile(string path, long sizeBytes, int fileSeed)
    {
        byte[] buf = new byte[4 * 1024 * 1024];
        for (int i = 0; i < buf.Length; i += 4)
            BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(i, 4), unchecked(fileSeed * 1664525 + i));

        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 1024 * 1024))
        {
            long remaining = sizeBytes;
            int block = 0;
            while (remaining > 0)
            {
                int chunk = (int)Math.Min(buf.Length, remaining);
                BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(0, 4), block++);
                fs.Write(buf, 0, chunk);
                sha.AppendData(buf, 0, chunk);
                remaining -= chunk;
            }
            fs.Flush(flushToDisk: true);
        }
        return Convert.ToHexString(sha.GetHashAndReset());
    }

    private static string PickLargestNtfsRoot()
    {
        string defaultTemp = Path.GetTempPath();
        try
        {
            string? best = DriveInfo.GetDrives()
                .Where(d => d.IsReady && d.DriveType == DriveType.Fixed && d.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(d => d.AvailableFreeSpace)
                .Select(d => d.RootDirectory.FullName)
                .FirstOrDefault();

            if (!string.IsNullOrEmpty(best))
            {
                var bestDrive = new DriveInfo(best);
                var tempDrive = new DriveInfo(Path.GetPathRoot(defaultTemp)!);
                if (bestDrive.AvailableFreeSpace > tempDrive.AvailableFreeSpace + 2L * 1024 * 1024 * 1024)
                    return best;
            }
        }
        catch { }
        return defaultTemp;
    }

    public void Dispose() => TestHelpers.SafeDeleteDirectory(_sandbox);
}

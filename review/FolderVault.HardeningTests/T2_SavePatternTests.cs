using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using FolderVault.FileSystem;
using FolderVault.Services;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

public sealed class T2_SavePatternTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;
    private readonly string _appData;
    private readonly string _outside;
    private readonly string _vaultFolder;

    public T2_SavePatternTests(ITestOutputHelper output)
    {
        _out = output;
        _sandbox = Path.Combine(Path.GetTempPath(), "FVHardeningT2_" + Guid.NewGuid().ToString("N"));
        _appData = Path.Combine(_sandbox, "AppData");
        _outside = Path.Combine(_sandbox, "Outside");
        _vaultFolder = Path.Combine(_sandbox, "Vault");
        Directory.CreateDirectory(_appData);
        Directory.CreateDirectory(_outside);
        Directory.CreateDirectory(_vaultFolder);
    }

    [Fact]
    public async Task T2a_WordExcelStyle_FileReplace_MatchesOutsideCopy()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        var rng = new Random(202601);
        byte[] v1 = new byte[128 * 1024];
        byte[] v2 = new byte[192 * 1024];
        byte[] v3 = new byte[96 * 1024];
        rng.NextBytes(v1);
        rng.NextBytes(v2);
        rng.NextBytes(v3);

        string outDoc = Path.Combine(_outside, "report.xlsx");
        string outTmp = Path.Combine(_outside, "~tmp1234.tmp");
        string outBak = Path.Combine(_outside, "report.xlsx.bak");
        string inDoc = Path.Combine(_vaultFolder, "report.xlsx");
        string inTmp = Path.Combine(_vaultFolder, "~tmp1234.tmp");
        string inBak = Path.Combine(_vaultFolder, "report.xlsx.bak");

        File.WriteAllBytes(outDoc, v1);
        File.WriteAllBytes(inDoc, v1);
        File.WriteAllBytes(outTmp, v2);
        File.WriteAllBytes(inTmp, v2);

        File.Replace(outTmp, outDoc, outBak);
        File.Replace(inTmp, inDoc, inBak);

        Assert.False(File.Exists(inTmp));
        Assert.Equal(TestHelpers.Sha256Hex(outDoc), TestHelpers.Sha256Hex(inDoc));
        Assert.Equal(TestHelpers.Sha256Hex(outBak), TestHelpers.Sha256Hex(inBak));

        string outTmp2 = Path.Combine(_outside, "~tmp5678.tmp");
        string inTmp2 = Path.Combine(_vaultFolder, "~tmp5678.tmp");
        File.WriteAllBytes(outTmp2, v3);
        File.WriteAllBytes(inTmp2, v3);
        File.Replace(outTmp2, outDoc, destinationBackupFileName: null);
        File.Replace(inTmp2, inDoc, destinationBackupFileName: null);

        Assert.False(File.Exists(inTmp2));
        Assert.Equal(TestHelpers.Sha256Hex(outDoc), TestHelpers.Sha256Hex(inDoc));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        Assert.Equal(TestHelpers.Sha256Hex(outDoc), TestHelpers.Sha256Hex(inDoc));
        Assert.Equal(TestHelpers.Sha256Hex(outBak), TestHelpers.Sha256Hex(inBak));
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        Report.Line(_out, "T2(a) File.Replace (with and without backup): matched outside copy across remount.");
        Report.SectionTableRow("T2", "| T2(a) File.Replace (Word/Excel) | 2 replacements + remount | Exact SHA-256 match | Pass |");
    }

    [Fact]
    public async Task T2b_NotepadStyle_TruncateAndRewrite_MatchesOutsideCopy()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        var rng = new Random(202602);
        byte[] s1 = new byte[200 * 1024];
        byte[] s2 = new byte[40 * 1024];
        byte[] s3 = new byte[260 * 1024];
        byte[] s4 = new byte[95];
        rng.NextBytes(s1);
        rng.NextBytes(s2);
        rng.NextBytes(s3);
        rng.NextBytes(s4);

        string outFile = Path.Combine(_outside, "notes.txt");
        string inFile = Path.Combine(_vaultFolder, "notes.txt");

        File.WriteAllBytes(outFile, s1);
        File.WriteAllBytes(inFile, s1);
        Assert.Equal(TestHelpers.Sha256Hex(outFile), TestHelpers.Sha256Hex(inFile));

        using (var fs = new FileStream(outFile, FileMode.Create, FileAccess.Write, FileShare.None))
            fs.Write(s2);
        using (var fs = new FileStream(inFile, FileMode.Create, FileAccess.Write, FileShare.None))
            fs.Write(s2);
        Assert.Equal(TestHelpers.Sha256Hex(outFile), TestHelpers.Sha256Hex(inFile));

        using (var fs = new FileStream(outFile, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            fs.SetLength(0);
            fs.Write(s3);
        }
        using (var fs = new FileStream(inFile, FileMode.Open, FileAccess.Write, FileShare.None))
        {
            fs.SetLength(0);
            fs.Write(s3);
        }
        Assert.Equal(TestHelpers.Sha256Hex(outFile), TestHelpers.Sha256Hex(inFile));

        using (var fs = new FileStream(outFile, FileMode.Truncate, FileAccess.Write, FileShare.None))
            fs.Write(s4);
        using (var fs = new FileStream(inFile, FileMode.Truncate, FileAccess.Write, FileShare.None))
            fs.Write(s4);
        Assert.Equal(TestHelpers.Sha256Hex(outFile), TestHelpers.Sha256Hex(inFile));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        Assert.Equal(TestHelpers.Sha256Hex(outFile), TestHelpers.Sha256Hex(inFile));
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        Report.Line(_out, "T2(b) Truncate-and-rewrite: matched outside copy across FileMode.Create, SetLength(0), FileMode.Truncate, and remount.");
        Report.SectionTableRow("T2", "| T2(b) Truncate & rewrite (Notepad) | 4 rewrite phases + remount | Exact SHA-256 match | Pass |");
    }

    [Fact]
    public async Task T2c_TarExe_Extract500FilesFromZip_MatchesOutsideCopy()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string srcTree = Path.Combine(_sandbox, "ZipSrc");
        Directory.CreateDirectory(srcTree);
        var rng = new Random(202603);
        var expected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < 500; i++)
        {
            string sub = $"dir_{i % 10:D2}";
            Directory.CreateDirectory(Path.Combine(srcTree, sub));
            string rel = Path.Combine(sub, $"file_{i:D3}.bin");
            int len = (i % 25 == 0) ? 0 : (i % 50 == 1 ? 70_000 : 1024 + (i * 17) % 4096);
            byte[] buf = new byte[len];
            rng.NextBytes(buf);
            File.WriteAllBytes(Path.Combine(srcTree, rel), buf);
            expected[rel] = Convert.ToHexString(SHA256.HashData(buf));
        }

        string zipPath = Path.Combine(_sandbox, "bundle500.zip");
        ZipFile.CreateFromDirectory(srcTree, zipPath);

        string outExtract = Path.Combine(_outside, "extracted");
        Directory.CreateDirectory(outExtract);
        RunExe("tar.exe", $"-xf \"{zipPath}\" -C \"{outExtract}\"");

        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        string inExtract = Path.Combine(_vaultFolder, "extracted");
        Directory.CreateDirectory(inExtract);
        var sw = Stopwatch.StartNew();
        RunExe("tar.exe", $"-xf \"{zipPath}\" -C \"{inExtract}\"");
        sw.Stop();

        foreach (var (rel, sha) in expected)
        {
            string outF = Path.Combine(outExtract, rel);
            string inF = Path.Combine(inExtract, rel);
            Assert.True(File.Exists(inF), $"Missing extracted file inside vault: {rel}");
            Assert.Equal(sha, TestHelpers.Sha256Hex(outF));
            Assert.Equal(sha, TestHelpers.Sha256Hex(inF));
        }

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        foreach (var (rel, sha) in expected)
        {
            string inF = Path.Combine(inExtract, rel);
            Assert.True(File.Exists(inF), $"Missing extracted file after remount: {rel}");
            Assert.Equal(sha, TestHelpers.Sha256Hex(inF));
        }
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        Report.Line(_out, $"T2(c) tar.exe extracted 500 files in {sw.Elapsed.TotalSeconds:F1} s; all SHA-256 matched before and after remount.");
        Report.SectionTableRow("T2", $"| T2(c) tar.exe zip extract | 500 files ({sw.Elapsed.TotalSeconds:F1} s) | All 500 SHA-256 match | Pass |");
    }

    [Fact]
    public async Task T2d_GitCloneDepth1_FsckAndStatusClean_AndFilesMatchOutsideCopy()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        const string repoUrl = "https://github.com/octocat/Hello-World.git";
        string outClone = Path.Combine(_outside, "HelloWorld");
        RunExe("git.exe", $"clone --depth 1 \"{repoUrl}\" \"{outClone}\"");

        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        string inClone = Path.Combine(_vaultFolder, "HelloWorld");
        RunExe("git.exe", $"clone --depth 1 \"{repoUrl}\" \"{inClone}\"");

        string fsck1 = RunExe("git.exe", "fsck --full", workingDir: inClone);
        string status1 = RunExe("git.exe", "status --porcelain", workingDir: inClone);
        Assert.True(string.IsNullOrWhiteSpace(status1), $"git status was not clean: {status1}");

        CompareWorkingTree(outClone, inClone);

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        string fsck2 = RunExe("git.exe", "fsck --full", workingDir: inClone);
        string status2 = RunExe("git.exe", "status --porcelain", workingDir: inClone);
        Assert.True(string.IsNullOrWhiteSpace(status2), $"git status after remount was not clean: {status2}");
        CompareWorkingTree(outClone, inClone);

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        Report.Line(_out, $"T2(d) git clone --depth 1 + git fsck + git status clean across remount.");
        Report.SectionTableRow("T2", "| T2(d) git clone --depth 1 | git fsck + status + working tree SHA-256 | Clean & matched | Pass |");
        _ = fsck1;
        _ = fsck2;
    }

    private static void CompareWorkingTree(string outsideRoot, string vaultRoot)
    {
        var outFiles = Directory.EnumerateFiles(outsideRoot, "*", SearchOption.AllDirectories)
            .Select(p => Path.GetRelativePath(outsideRoot, p))
            .Where(rel => !rel.StartsWith(".git\\", StringComparison.OrdinalIgnoreCase) &&
                          !rel.Equals(".git", StringComparison.OrdinalIgnoreCase))
            .OrderBy(r => r, StringComparer.OrdinalIgnoreCase)
            .ToList();

        Assert.NotEmpty(outFiles);
        foreach (string rel in outFiles)
        {
            string outF = Path.Combine(outsideRoot, rel);
            string inF = Path.Combine(vaultRoot, rel);
            Assert.True(File.Exists(inF), $"Missing cloned file inside vault: {rel}");
            Assert.Equal(TestHelpers.Sha256Hex(outF), TestHelpers.Sha256Hex(inF));
        }

        string outHead = RunExe("git.exe", "rev-parse HEAD", workingDir: outsideRoot).Trim();
        string inHead = RunExe("git.exe", "rev-parse HEAD", workingDir: vaultRoot).Trim();
        Assert.Equal(outHead, inHead);
    }

    private static string RunExe(string exe, string args, string? workingDir = null)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        if (!string.IsNullOrEmpty(workingDir))
            psi.WorkingDirectory = workingDir;

        using var p = Process.Start(psi)!;
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        if (!p.WaitForExit(120_000))
        {
            try { p.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException($"{exe} {args} timed out.");
        }
        if (p.ExitCode != 0)
            throw new InvalidOperationException($"{exe} {args} failed ({p.ExitCode}): {stderr}\n{stdout}");
        return stdout;
    }

    public void Dispose() => TestHelpers.SafeDeleteDirectory(_sandbox);
}

using System.Diagnostics;
using System.Text;
using FolderVault.FileSystem;
using FolderVault.Services;
using Microsoft.Win32;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

[Trait("Category", "WinFspSuite")]
public sealed class T6_WinFspSuiteTests : IDisposable
{
    private static readonly (string Pattern, string Reason)[] Exclusions =
    {
        ("-stream*", "Alternate data streams (ADS) are not supported by FolderVault."),
        ("-*_stream*", "Alternate data streams (ADS) are not supported by FolderVault."),
        ("-ea*", "Extended attributes (EA) are not supported by FolderVault."),
        ("-*_ea*", "Extended attributes (EA) are not supported by FolderVault."),
        ("-reparse*", "Reparse points, junctions, and symlinks are deliberately unsupported (P1)."),
        ("-*_reparse*", "Reparse points, junctions, and symlinks are deliberately unsupported (P1)."),
        ("-symlink*", "Symbolic links are deliberately unsupported (P1)."),
        ("-*symlink*", "Symbolic links are deliberately unsupported (P1)."),
        ("-hardlink*", "Hard links are not supported by FolderVault or WinFsp directory mounts."),
        ("-*hardlink*", "Hard links are not supported by FolderVault or WinFsp directory mounts."),
        ("-link*", "Hard link operations are not supported by FolderVault."),
        ("-*_link*", "Hard link operations are not supported by FolderVault.")
    };

    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;
    private readonly string _appData;
    private readonly string _vaultFolder;

    public T6_WinFspSuiteTests(ITestOutputHelper output)
    {
        _out = output;
        _sandbox = Path.Combine(Path.GetTempPath(), "FVHardeningT6_" + Guid.NewGuid().ToString("N"));
        _appData = Path.Combine(_sandbox, "AppData");
        _vaultFolder = Path.Combine(_sandbox, "MountTarget");
        Directory.CreateDirectory(_appData);
        Directory.CreateDirectory(_vaultFolder);
    }

    [Fact]
    public async Task T6_WinFspOfficialTestSuite_ExternalResilient_PassesSupportedTests()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out string version), "WinFsp is not installed.");
        string? exePath = FindWinFspTestsExe();
        Assert.False(string.IsNullOrEmpty(exePath), "winfsp-tests-x64.exe not found in WinFsp install folder.");

        Report.Line(_out, $"T6 WinFsp version={version}, exe={exePath}");
        foreach (var (pattern, reason) in Exclusions)
            Report.Line(_out, $"T6 exclusion `{pattern}`: {reason}");

        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(_vaultFolder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        var psi = new ProcessStartInfo(exePath!)
        {
            WorkingDirectory = _vaultFolder,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("--external");
        psi.ArgumentList.Add("--resilient");
        psi.ArgumentList.Add("+*");
        foreach (var (pattern, _) in Exclusions)
            psi.ArgumentList.Add(pattern);

        var stdoutSb = new StringBuilder();
        var stderrSb = new StringBuilder();
        var sw = Stopwatch.StartNew();

        int exitCode;
        try
        {
            using var proc = new Process { StartInfo = psi };
            proc.OutputDataReceived += (_, e) => { if (e.Data != null) lock (stdoutSb) stdoutSb.AppendLine(e.Data); };
            proc.ErrorDataReceived += (_, e) => { if (e.Data != null) lock (stderrSb) stderrSb.AppendLine(e.Data); };
            Assert.True(proc.Start(), "Failed to start winfsp-tests-x64.exe.");
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            bool finished = proc.WaitForExit(30 * 60 * 1000);
            if (!finished)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                throw new TimeoutException("winfsp-tests-x64.exe timed out after 30 minutes.");
            }
            proc.WaitForExit();
            exitCode = proc.ExitCode;
        }
        finally
        {
            sw.Stop();
            m.TryLockVault(vm.VaultId, force: true, out _);
        }

        string resultsDir = Environment.GetEnvironmentVariable("RESULTS") ?? _sandbox;
        Directory.CreateDirectory(resultsDir);
        string logPath = Path.Combine(resultsDir, "winfsp-tests.log");
        string fullLog = stdoutSb.ToString() +
                         (stderrSb.Length > 0 ? Environment.NewLine + "=== STDERR ===" + Environment.NewLine + stderrSb : string.Empty);
        File.WriteAllText(logPath, fullLog);

        string[] lines = fullLog.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        int okLines = lines.Count(l => l.Contains("OK", StringComparison.OrdinalIgnoreCase));
        int failLines = lines.Count(l => l.Contains("FAIL", StringComparison.OrdinalIgnoreCase));
        string tail = string.Join(" | ", lines.TakeLast(5));

        Report.Line(_out, $"T6 winfsp-tests-x64.exe exited {exitCode} in {sw.Elapsed.TotalSeconds:F1} s (log={logPath}). Tail: {tail}");
        Report.SectionTableRow("T6", $"| winfsp-tests-x64.exe (--external --resilient) | Exit {exitCode} in {sw.Elapsed.TotalSeconds:F1} s (OK lines={okLines}, FAIL lines={failLines}) | Excluded: stream, ea, reparse/symlink, hardlink | {(exitCode == 0 ? "Pass" : "Fail")} |");

        Assert.True(exitCode == 0,
            $"winfsp-tests-x64.exe exited with code {exitCode}. Tail:\n{string.Join(Environment.NewLine, lines.TakeLast(30))}");
    }

    private static string? FindWinFspTestsExe()
    {
        var candidates = new List<string>();
        try
        {
            using var k1 = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\WinFsp");
            if (k1?.GetValue("InstallDir") is string dir1)
                candidates.Add(Path.Combine(dir1, "bin", "winfsp-tests-x64.exe"));
            using var k2 = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WinFsp");
            if (k2?.GetValue("InstallDir") is string dir2)
                candidates.Add(Path.Combine(dir2, "bin", "winfsp-tests-x64.exe"));
        }
        catch { }

        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrEmpty(pf86))
            candidates.Add(Path.Combine(pf86, "WinFsp", "bin", "winfsp-tests-x64.exe"));
        if (!string.IsNullOrEmpty(pf))
            candidates.Add(Path.Combine(pf, "WinFsp", "bin", "winfsp-tests-x64.exe"));
        candidates.Add(@"C:\Program Files (x86)\WinFsp\bin\winfsp-tests-x64.exe");
        candidates.Add(@"C:\Program Files\WinFsp\bin\winfsp-tests-x64.exe");

        return candidates.FirstOrDefault(File.Exists);
    }

    public void Dispose() => TestHelpers.SafeDeleteDirectory(_sandbox);
}

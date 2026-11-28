using System.Security.Cryptography;
using System.Text;
using FolderVault.Services;
using Xunit;
using Xunit.Abstractions;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace FolderVault.HardeningTests;

internal static class TestMode
{
    public static bool IsFull =>
        string.Equals(Environment.GetEnvironmentVariable("FV_TEST_MODE"), "full", StringComparison.OrdinalIgnoreCase);

    public static int GetSeed(string envVar = "FV_FUZZ_SEED", int defaultSeed = 20261128)
    {
        string? raw = Environment.GetEnvironmentVariable(envVar);
        return int.TryParse(raw, out int parsed) ? parsed : defaultSeed;
    }
}

internal static class Report
{
    private static readonly object Gate = new();

    public static void Line(ITestOutputHelper output, string text)
    {
        output.WriteLine(text);
        string? path = Environment.GetEnvironmentVariable("HARDENING_REPORT");
        if (string.IsNullOrEmpty(path)) return;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        lock (Gate) File.AppendAllText(path, "- " + text + Environment.NewLine);
    }

    public static void SectionTableRow(string sectionId, string rowMarkdown)
    {
        string? dir = Environment.GetEnvironmentVariable("HARDENING_TABLE_DIR");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        string file = Path.Combine(dir, $"{sectionId}.rows.md");
        lock (Gate) File.AppendAllText(file, rowMarkdown + Environment.NewLine);
    }
}

internal static class TestHelpers
{
    public static readonly byte[] DefaultPassword = Encoding.UTF8.GetBytes("Hardening#Test2026");

    public static VaultManager NewManager(string appData, params string[] searchRoots) =>
        new(appData, enableInactivityTimer: false, additionalRecoverySearchRoots: searchRoots);

    public static string Sha256Hex(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    public static void SafeDeleteDirectory(string path)
    {
        try
        {
            if (!Directory.Exists(path)) return;
            foreach (string f in Directory.EnumerateFiles(path, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 }))
            {
                try
                {
                    if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) == 0)
                        File.SetAttributes(f, FileAttributes.Normal);
                }
                catch { }
            }
            foreach (string d in Directory.EnumerateDirectories(path, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 }))
            {
                try
                {
                    if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) == 0)
                        File.SetAttributes(d, FileAttributes.Normal);
                }
                catch { }
            }
            Directory.Delete(path, recursive: true);
        }
        catch { }
    }
}

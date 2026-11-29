using System.Text;
using System.Text.RegularExpressions;

namespace FolderVault.Services;

/// <summary>
/// Writes sanitized crash and unexpected-error diagnostics to %LOCALAPPDATA%\FolderVault\logs.
/// Never writes passwords, cryptographic keys, raw byte buffers, file paths, or user file names/contents.
/// </summary>
public static class SafeExceptionLogger
{
    private static readonly object WriteLock = new();
    private static readonly object SensitiveRootsLock = new();
    private static readonly HashSet<string> SensitiveRoots = new(StringComparer.OrdinalIgnoreCase);

    private const long MaxDailyLogBytes = 5 * 1024 * 1024;
    private const int MaxMessageLength = 1024;
    private const int MaxInnerDepth = 6;

    private static readonly Regex SecretKeyValuePattern = new(
        @"(?i)\b(password|passphrase|pwd|master[\s_-]*key|manifest[\s_-]*key|file[\s_-]*key|header[\s_-]*mac[\s_-]*key|content[\s_-]*root[\s_-]*key|recovery[\s_-]*key|secret|bearer)\b(\s*[:=]\s*)(""[^""]*""|'[^']*'|[^\s,;]+)",
        RegexOptions.Compiled);

    private static readonly Regex QuotedWindowsOrUncOrVirtualPathPattern = new(
        @"(?<quote>[""'])(?:(?:\\\\\?\\UNC\\|\\\\\?\\)?(?:[A-Za-z]:[\\/]|\\\\)[^""'\r\n]+|\\[^""'\s\\\r\n][^""'\r\n]*)(?<=\S)\k<quote>",
        RegexOptions.Compiled);

    private static readonly Regex UnquotedDriveOrUncPathPattern = new(
        @"(?:\\\\\?\\UNC\\|\\\\\?\\)?(?:[A-Za-z]:[\\/]|\\\\[^\s\\/:*?""'<>|\r\n]+)[^\s""'\r\n,;()\[\]{}<>|*?]*",
        RegexOptions.Compiled);

    private static readonly Regex UnquotedRelativeVaultPathPattern = new(
        @"(?<![A-Za-z0-9_:])\\[^\s\\/:*?""'<>|\r\n]+(?:[\\/][^\s\\/:*?""'<>|\r\n]+)+",
        RegexOptions.Compiled);

    public static string DefaultLogsDirectory =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "FolderVault",
            "logs");

    public static void RegisterSensitiveRoot(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return;
        string normalized = path.Trim().TrimEnd('\\', '/');
        if (normalized.Length < 2)
            return;
        lock (SensitiveRootsLock)
            SensitiveRoots.Add(normalized);
    }

    public static void UnregisterSensitiveRoot(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return;
        string normalized = path.Trim().TrimEnd('\\', '/');
        lock (SensitiveRootsLock)
            SensitiveRoots.Remove(normalized);
    }

    public static string? Log(string source, Exception exception, string? logsDirectory = null)
    {
        try
        {
            string dir = string.IsNullOrWhiteSpace(logsDirectory) ? DefaultLogsDirectory : logsDirectory;
            Directory.CreateDirectory(dir);

            string filePath = Path.Combine(dir, $"error-{DateTime.UtcNow:yyyyMMdd}.log");
            string entry = FormatLogEntry(source, exception);

            lock (WriteLock)
            {
                if (File.Exists(filePath) && new FileInfo(filePath).Length >= MaxDailyLogBytes)
                    return filePath;

                File.AppendAllText(filePath, entry, Encoding.UTF8);
            }

            return filePath;
        }
        catch
        {
            return null;
        }
    }

    public static string SanitizeMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return "(no message)";

        string scrubbed = SecretKeyValuePattern.Replace(message, "$1$2[REDACTED]");

        string[] rootsSnapshot;
        lock (SensitiveRootsLock)
            rootsSnapshot = SensitiveRoots.OrderByDescending(r => r.Length).ToArray();

        foreach (string root in rootsSnapshot)
        {
            if (scrubbed.Contains(root, StringComparison.OrdinalIgnoreCase))
            {
                string rootPattern = Regex.Escape(root) + @"(?:[\\/][^""'\r\n]*)?";
                scrubbed = Regex.Replace(scrubbed, rootPattern, "[PATH]", RegexOptions.IgnoreCase);
            }
        }

        scrubbed = QuotedWindowsOrUncOrVirtualPathPattern.Replace(scrubbed, m => $"{m.Groups["quote"].Value}[PATH]{m.Groups["quote"].Value}");
        scrubbed = UnquotedDriveOrUncPathPattern.Replace(scrubbed, "[PATH]");
        scrubbed = UnquotedRelativeVaultPathPattern.Replace(scrubbed, "[PATH]");

        if (scrubbed.Length > MaxMessageLength)
            scrubbed = scrubbed[..MaxMessageLength] + "...";
        return scrubbed;
    }

    public static string BuildUserErrorMessage(string summary, string? logsDirectory = null)
    {
        string dir = string.IsNullOrWhiteSpace(logsDirectory) ? DefaultLogsDirectory : logsDirectory;
        return $"{summary}\n\nDetails have been written to:\n{dir}\n\nNo passwords, keys, or file contents are included in the log.";
    }

    private static string FormatLogEntry(string source, Exception exception)
    {
        var sb = new StringBuilder();
        sb.AppendLine("========================================");
        sb.AppendLine($"TimestampUtc: {DateTime.UtcNow:O}");
        sb.AppendLine($"Source: {(string.IsNullOrWhiteSpace(source) ? "Unknown" : source)}");
        sb.AppendLine($"ProcessId: {Environment.ProcessId}");

        Exception? current = exception;
        int depth = 0;
        while (current != null && depth < MaxInnerDepth)
        {
            string prefix = depth == 0 ? "Exception" : $"InnerException[{depth}]";
            sb.AppendLine($"{prefix}: {current.GetType().FullName} (HResult=0x{current.HResult:X8})");
            sb.AppendLine($"Message: {SanitizeMessage(current.Message)}");
            if (!string.IsNullOrWhiteSpace(current.StackTrace))
            {
                sb.AppendLine("StackTrace:");
                sb.AppendLine(current.StackTrace);
            }
            current = current.InnerException;
            depth++;
        }

        return sb.ToString();
    }
}

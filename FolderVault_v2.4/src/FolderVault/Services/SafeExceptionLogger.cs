using System.Text;
using System.Text.RegularExpressions;

namespace FolderVault.Services;

/// <summary>
/// Writes sanitized crash and unexpected-error diagnostics to %LOCALAPPDATA%\FolderVault\logs.
/// Never writes passwords, cryptographic keys, raw byte buffers, or user file contents.
/// </summary>
public static class SafeExceptionLogger
{
    private static readonly object WriteLock = new();
    private const long MaxDailyLogBytes = 5 * 1024 * 1024;
    private const int MaxMessageLength = 1024;
    private const int MaxInnerDepth = 6;

    private static readonly Regex SecretKeyValuePattern = new(
        @"(?i)\b(password|passphrase|pwd|master[\s_-]*key|manifest[\s_-]*key|file[\s_-]*key|header[\s_-]*mac[\s_-]*key|content[\s_-]*root[\s_-]*key|recovery[\s_-]*key|secret|bearer)\b(\s*[:=]\s*)(""[^""]*""|'[^']*'|[^\s,;]+)",
        RegexOptions.Compiled);

    public static string DefaultLogsDirectory =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "FolderVault",
            "logs");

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

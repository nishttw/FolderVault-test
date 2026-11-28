using System.Security.Cryptography;

namespace FolderVault.Crypto;

/// <summary>
/// Best-effort file deletion helper.
///
/// IMPORTANT HONEST LIMITATION:
/// Overwriting file bytes before deletion is effective only on mechanical spinning HDDs.
/// It does NOT guarantee plaintext erasure on modern NVMe/SATA SSDs due to Flash Translation Layer
/// (FTL) wear-leveling, over-provisioning, and TRIM. On SSDs, rely on Windows BitLocker / Device
/// Encryption and create sensitive files directly inside an already-protected folder so plaintext
/// never touches unencrypted flash pages.
/// </summary>
public static class BestEffortDelete
{
    public static void DeleteFile(string path, bool bestEffortOverwriteForHdd = true)
    {
        if (!File.Exists(path))
            return;

        try
        {
            File.SetAttributes(path, FileAttributes.Normal);

            if (bestEffortOverwriteForHdd)
            {
                long length = new FileInfo(path).Length;
                if (length > 0)
                {
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                    byte[] buffer = new byte[65536];
                    long remaining = length;
                    while (remaining > 0)
                    {
                        int toWrite = (int)Math.Min(buffer.Length, remaining);
                        RandomNumberGenerator.Fill(buffer.AsSpan(0, toWrite));
                        fs.Write(buffer, 0, toWrite);
                        remaining -= toWrite;
                    }
                    fs.Flush(flushToDisk: true);
                }
            }

            string dir = Path.GetDirectoryName(path) ?? string.Empty;
            string scrubbedPath = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".del");
            try
            {
                File.Move(path, scrubbedPath, overwrite: true);
                File.Delete(scrubbedPath);
            }
            catch
            {
                File.Delete(path);
            }
        }
        catch
        {
            if (File.Exists(path))
                File.Delete(path);
        }
    }

    public static void DeleteDirectoryRecursive(string directoryPath, bool bestEffortOverwriteForHdd = true)
    {
        if (!Directory.Exists(directoryPath))
            return;

        foreach (string file in Directory.EnumerateFiles(directoryPath, "*", SearchOption.AllDirectories))
        {
            DeleteFile(file, bestEffortOverwriteForHdd);
        }

        var dirs = Directory.EnumerateDirectories(directoryPath, "*", SearchOption.AllDirectories)
                            .OrderByDescending(d => d.Length)
                            .ToList();
        foreach (string sub in dirs)
        {
            try
            {
                File.SetAttributes(sub, FileAttributes.Normal);
                Directory.Delete(sub, recursive: false);
            }
            catch { }
        }

        Directory.Delete(directoryPath, recursive: true);
    }
}

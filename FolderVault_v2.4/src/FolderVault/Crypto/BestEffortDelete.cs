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
    private static bool IsPathInsideRoot(string candidatePath, string rootDirectory)
    {
        string rootFull = Path.GetFullPath(rootDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        string candidateFull = Path.GetFullPath(candidatePath);
        return candidateFull.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase);
    }

    public static void DeleteFile(string path, bool bestEffortOverwriteForHdd = true, string? requiredRootDirectory = null)
    {
        string fullPath = Path.GetFullPath(path);
        if (requiredRootDirectory != null && !IsPathInsideRoot(fullPath, requiredRootDirectory))
            throw new UnauthorizedAccessException($"Refusing to delete path outside staged folder: '{fullPath}'.");

        FileAttributes attrs;
        try
        {
            attrs = File.GetAttributes(fullPath);
        }
        catch (FileNotFoundException)
        {
            return;
        }
        catch (DirectoryNotFoundException)
        {
            return;
        }

        // Never follow or overwrite through a junction/symlink; delete only the link itself.
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            if ((attrs & FileAttributes.Directory) != 0)
                Directory.Delete(fullPath, recursive: false);
            else
                File.Delete(fullPath);
            return;
        }

        if ((attrs & FileAttributes.Directory) != 0 || !File.Exists(fullPath))
            return;

        try
        {
            File.SetAttributes(fullPath, FileAttributes.Normal);

            if (bestEffortOverwriteForHdd)
            {
                long length = new FileInfo(fullPath).Length;
                if (length > 0)
                {
                    using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Write, FileShare.None);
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

            string dir = Path.GetDirectoryName(fullPath) ?? string.Empty;
            string scrubbedPath = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".del");
            if (requiredRootDirectory != null && !IsPathInsideRoot(scrubbedPath, requiredRootDirectory))
            {
                File.Delete(fullPath);
                return;
            }

            try
            {
                File.Move(fullPath, scrubbedPath, overwrite: true);
                File.Delete(scrubbedPath);
            }
            catch
            {
                File.Delete(fullPath);
            }
        }
        catch
        {
            if (File.Exists(fullPath) && (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) == 0)
                File.Delete(fullPath);
        }
    }

    public static void DeleteDirectoryRecursive(string directoryPath, bool bestEffortOverwriteForHdd = true)
    {
        string rootFull = Path.GetFullPath(directoryPath);
        FileAttributes rootAttrs;
        try
        {
            rootAttrs = File.GetAttributes(rootFull);
        }
        catch (FileNotFoundException)
        {
            return;
        }
        catch (DirectoryNotFoundException)
        {
            return;
        }

        if ((rootAttrs & FileAttributes.ReparsePoint) != 0)
        {
            if ((rootAttrs & FileAttributes.Directory) != 0)
                Directory.Delete(rootFull, recursive: false);
            else
                File.Delete(rootFull);
            return;
        }

        if ((rootAttrs & FileAttributes.Directory) == 0)
        {
            DeleteFile(rootFull, bestEffortOverwriteForHdd);
            return;
        }

        var subdirs = new List<string>();
        var pending = new Stack<string>();
        pending.Push(rootFull);

        var enumOpts = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            AttributesToSkip = 0
        };

        while (pending.Count > 0)
        {
            string current = pending.Pop();
            var di = new DirectoryInfo(current);
            foreach (FileSystemInfo entry in di.EnumerateFileSystemInfos("*", enumOpts))
            {
                string entryFull = Path.GetFullPath(entry.FullName);
                if (!IsPathInsideRoot(entryFull, rootFull))
                    continue;

                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    try
                    {
                        if ((entry.Attributes & FileAttributes.Directory) != 0)
                            Directory.Delete(entryFull, recursive: false);
                        else
                            File.Delete(entryFull);
                    }
                    catch { }
                    continue;
                }

                if ((entry.Attributes & FileAttributes.Directory) != 0)
                {
                    subdirs.Add(entryFull);
                    pending.Push(entryFull);
                }
                else
                {
                    DeleteFile(entryFull, bestEffortOverwriteForHdd, requiredRootDirectory: rootFull);
                }
            }
        }

        subdirs.Sort((a, b) => b.Length.CompareTo(a.Length));
        foreach (string sub in subdirs)
        {
            if (!IsPathInsideRoot(sub, rootFull))
                continue;
            try
            {
                FileAttributes subAttrs = File.GetAttributes(sub);
                if ((subAttrs & FileAttributes.ReparsePoint) == 0)
                    File.SetAttributes(sub, FileAttributes.Normal);
                Directory.Delete(sub, recursive: false);
            }
            catch { }
        }

        try
        {
            File.SetAttributes(rootFull, FileAttributes.Normal);
            Directory.Delete(rootFull, recursive: false);
        }
        catch
        {
            if (Directory.Exists(rootFull))
                Directory.Delete(rootFull, recursive: false);
        }
    }
}

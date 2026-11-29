using Fsp;

namespace FolderVault.FileSystem;

/// <summary>
/// Manages WinFsp disk-mode directory mounts (zero virtual drive letters).
/// Enforces NTFS parent volume checks and exposes open-handle counts for safe locking.
/// </summary>
public sealed class VaultMountManager : IDisposable
{
    private readonly Dictionary<string, MountedVaultSession> _activeMounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public sealed class MountedVaultSession : IDisposable
    {
        public required string VaultId { get; init; }
        public required string MountPath { get; init; }
        public required EncryptedVaultFileSystem FileSystem { get; init; }
        public required FileSystemHost Host { get; init; }
        public DateTime MountedAtUtc { get; } = DateTime.UtcNow;

        public void Dispose()
        {
            try { FileSystem.FlushAllOpenFiles(); } catch { }
            try { Host.Unmount(); } catch { }
            try { Host.Dispose(); } catch { }
            try { FileSystem.Dispose(); } catch { }
        }
    }

    public static bool IsWinFspInstalled(out string versionString)
    {
        try
        {
            Version v = FileSystemHost.Version();
            versionString = v.ToString();
            return true;
        }
        catch
        {
            versionString = "Not installed";
            return false;
        }
    }

    public static void EnsureNtfsVolume(string folderPath)
    {
        string? root = Path.GetPathRoot(Path.GetFullPath(folderPath));
        if (string.IsNullOrEmpty(root))
            throw new IOException($"Invalid folder path: {folderPath}");

        var drive = new DriveInfo(root);
        if (!drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException(
                $"FolderVault directory mounting requires an NTFS drive, but '{root}' is formatted as {drive.DriveFormat}. " +
                "Move the folder to an NTFS drive (such as C:\\) before protecting it.");
        }
    }

    public bool IsMounted(string vaultId)
    {
        lock (_lock)
            return _activeMounts.ContainsKey(vaultId);
    }

    public IReadOnlyList<string> GetMountedVaultIds()
    {
        lock (_lock)
            return _activeMounts.Keys.ToList();
    }

    public int GetOpenFileHandleCount(string vaultId)
    {
        lock (_lock)
        {
            return _activeMounts.TryGetValue(vaultId, out var session)
                ? session.FileSystem.ActiveOpenFileHandleCount
                : 0;
        }
    }

    public void FlushVault(string vaultId)
    {
        MountedVaultSession? session;
        lock (_lock)
            _activeMounts.TryGetValue(vaultId, out session);

        session?.FileSystem.FlushAllOpenFiles();
    }

    public EncryptedVaultFileSystem.FileSystemCallbackTimings? TakeAndResetFileSystemTimings(string vaultId)
    {
        MountedVaultSession? session;
        lock (_lock)
            _activeMounts.TryGetValue(vaultId, out session);

        return session?.FileSystem.TakeAndResetTimings();
    }

    public DateTime? GetLastActivityUtc(string vaultId)
    {
        lock (_lock)
        {
            return _activeMounts.TryGetValue(vaultId, out var session)
                ? session.FileSystem.LastActivityUtc
                : null;
        }
    }

    public void MountVault(
        string vaultId,
        string displayName,
        string vaultStoreDir,
        string mountDirectoryPath,
        byte[] masterKey,
        Action<string>? log = null)
    {
        EnsureNtfsVolume(mountDirectoryPath);

        lock (_lock)
        {
            if (_activeMounts.ContainsKey(vaultId))
                return;

            if (Directory.Exists(mountDirectoryPath))
            {
                if (Directory.EnumerateFileSystemEntries(mountDirectoryPath).Any())
                    throw new IOException($"Cannot unlock: a non-empty folder already exists at '{mountDirectoryPath}'.");
                Directory.Delete(mountDirectoryPath);
            }

            var fs = new EncryptedVaultFileSystem(vaultId, displayName, vaultStoreDir, masterKey, log);
            var host = new FileSystemHost(fs);

            int status;
            try
            {
                status = host.Mount(mountDirectoryPath, SecurityDescriptor: null, Synchronized: true, DebugLog: 0);
            }
            catch
            {
                try { host.Unmount(); } catch { }
                try { host.Dispose(); } catch { }
                try { fs.Dispose(); } catch { }
                throw;
            }
            if (status < 0)
            {
                try { host.Dispose(); } catch { }
                try { fs.Dispose(); } catch { }
                throw new IOException($"WinFsp failed to mount folder at '{mountDirectoryPath}' (NTSTATUS 0x{status:X8}). " +
                                      "Ensure WinFsp is installed from https://winfsp.dev/rel/ and FolderVault is NOT running elevated as Administrator.");
            }

            _activeMounts[vaultId] = new MountedVaultSession
            {
                VaultId = vaultId,
                MountPath = mountDirectoryPath,
                FileSystem = fs,
                Host = host
            };
        }
    }

    public void UnmountVault(string vaultId)
    {
        MountedVaultSession? session;
        lock (_lock)
        {
            if (!_activeMounts.Remove(vaultId, out session))
                return;
        }

        session.Dispose();
    }

    public void UnmountAll()
    {
        List<MountedVaultSession> sessions;
        lock (_lock)
        {
            sessions = _activeMounts.Values.ToList();
            _activeMounts.Clear();
        }

        foreach (var session in sessions)
            session.Dispose();
    }

    public void Dispose() => UnmountAll();
}

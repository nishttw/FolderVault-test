using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Fsp;
using Fsp.Interop;
using FolderVault.Crypto;
using FolderVault.Models;
using FspFileInfo = Fsp.Interop.FileInfo;

namespace FolderVault.FileSystem;

/// <summary>
/// Hardened v2.2 WinFsp encrypted filesystem:
/// - v2.2 Fix #2: RecoverPendingJournalsInternal() keeps .wal on disk (keepWalOnRecovery=true)
///   until SaveManifestInternal() durably persists manifest.enc, then deletes recovered .wal files.
/// </summary>
public sealed class EncryptedVaultFileSystem : FileSystemBase, IDisposable
{
    private const uint FILE_DIRECTORY_FILE = 0x00000001;
    private const uint FILE_NON_DIRECTORY_FILE = 0x00000040;
    private const uint FILE_DELETE_ON_CLOSE = 0x00001000;

    private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
    private const uint FILE_ATTRIBUTE_ARCHIVE = 0x00000020;
    private const uint FILE_ATTRIBUTE_NOT_CONTENT_INDEXED = 0x00002000;

    private const uint FSP_CLEANUP_DELETE = 0x01;
    private const uint FSP_CLEANUP_SET_ARCHIVE_BIT = 0x10;
    private const uint FSP_CLEANUP_SET_LAST_ACCESS_TIME = 0x20;
    private const uint FSP_CLEANUP_SET_LAST_WRITE_TIME = 0x40;
    private const uint FSP_CLEANUP_SET_CHANGE_TIME = 0x80;

    private readonly string _vaultId;
    private readonly string _volumeLabel;
    private readonly string _vaultStoreDir;
    private readonly string _blobsDir;
    private readonly string _manifestPath;
    private readonly MemoryHardening.PinnedKeyBuffer _manifestKey;
    private readonly MemoryHardening.PinnedKeyBuffer _contentRootKey;
    private readonly byte[] _defaultSecurityDescriptor;
    private readonly Action<string>? _log;
    private readonly object _fsLock = new();

    private readonly VaultManifest _manifest;
    private readonly Dictionary<Guid, OpenBlobHandle> _openBlobs = new();
    private readonly HashSet<OpenFileContext> _activeContexts = new();
    private readonly HashSet<Guid> _pendingWalCleanupBlobs = new();
    private readonly System.Threading.Timer _manifestDebounceTimer;
    private bool _manifestDirty;
    private bool _disposed;

    public DateTime LastActivityUtc { get; private set; } = DateTime.UtcNow;

    public int ActiveOpenFileHandleCount
    {
        get { lock (_fsLock) return _activeContexts.Count(c => !c.IsDirectory && !c.CleanedUp); }
    }

    public int ActiveOpenHandleCount
    {
        get { lock (_fsLock) return _activeContexts.Count(c => !c.CleanedUp); }
    }

    private sealed class OpenBlobHandle
    {
        public required ChunkedFileStore Store { get; init; }
        public int RefCount { get; set; }
        public bool DeleteOnFinalRelease { get; set; }
    }

    private sealed class OpenFileContext
    {
        public string VirtualPath { get; set; } = "\\";
        public bool IsDirectory { get; set; }
        public Guid BlobId { get; set; }
        public bool DeleteOnClose { get; set; }
        public bool Modified { get; set; }
        public bool CleanedUp { get; set; }
    }

    public EncryptedVaultFileSystem(
        string vaultId,
        string volumeLabel,
        string vaultStoreDir,
        byte[] masterKey,
        Action<string>? log = null)
    {
        _vaultId = vaultId;
        _volumeLabel = volumeLabel.Length > 31 ? volumeLabel[..31] : volumeLabel;
        _vaultStoreDir = vaultStoreDir;
        _blobsDir = Path.Combine(vaultStoreDir, "blobs");
        _manifestPath = Path.Combine(vaultStoreDir, "manifest.enc");
        _log = log;
        _manifestDebounceTimer = new System.Threading.Timer(
            OnManifestDebounceTick,
            null,
            Timeout.InfiniteTimeSpan,
            Timeout.InfiniteTimeSpan);

        Directory.CreateDirectory(_blobsDir);

        byte[] rawManifestKey = VaultCrypto.DeriveManifestKey(masterKey, vaultId);
        byte[] rawContentKey = VaultCrypto.DeriveContentRootKey(masterKey, vaultId);
        _manifestKey = new MemoryHardening.PinnedKeyBuffer(rawManifestKey);
        _contentRootKey = new MemoryHardening.PinnedKeyBuffer(rawContentKey);
        CryptographicOperations.ZeroMemory(rawManifestKey);
        CryptographicOperations.ZeroMemory(rawContentKey);

        _defaultSecurityDescriptor = BuildCurrentUserSecurityDescriptor();

        if (File.Exists(_manifestPath) || File.Exists(_manifestPath + ".bak"))
        {
            _manifest = VaultCrypto.LoadEncryptedManifest(_manifestPath, _manifestKey.Bytes, vaultId);
        }
        else
        {
            _manifest = new VaultManifest();
            EnsureRootEntry();
            SaveManifestInternal();
        }

        EnsureRootEntry();
        RecoverPendingJournalsInternal();
    }

    private void LogInfo(string message)
    {
        Trace.TraceInformation(message);
        try { _log?.Invoke(message); } catch { }
    }

    private void MarkManifestDirty()
    {
        _manifestDirty = true;
        if (_disposed) return;
        try { _manifestDebounceTimer.Change(TimeSpan.FromSeconds(2), Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { }
    }

    private void OnManifestDebounceTick(object? state)
    {
        lock (_fsLock)
        {
            if (_disposed || !_manifestDirty) return;
            try { SaveManifestInternal(); } catch { }
        }
    }

    /// <summary>
    /// v2.2 Fix #2 + v2.5 P2 reconciliation: Replays pending .wal files onto .fvb with keepWalOnRecovery=true
    /// and reconciles any entry whose manifest size lags behind the blob's HMAC-authenticated FVB2 header.
    /// </summary>
    private void RecoverPendingJournalsInternal()
    {
        bool manifestUpdated = false;
        var walFilesToCleanAfterManifestCommit = new List<string>();

        foreach (var entry in _manifest.Entries.Values.Where(e => !e.IsDirectory && e.BlobId != Guid.Empty))
        {
            if (entry.FileIndex == 0)
            {
                entry.FileIndex = _manifest.AllocateFileIndex();
                manifestUpdated = true;
            }

            string blobPath = GetBlobPath(entry.BlobId);
            if (!File.Exists(blobPath))
                continue;

            string walPath = blobPath + ".wal";
            bool hadWal = File.Exists(walPath);

            using var store = ChunkedFileStore.OpenExisting(
                blobPath,
                entry.BlobId,
                _contentRootKey.Bytes,
                expectedManifestLength: null,
                keepWalOnRecovery: true);

            if (store.LogicalLength != entry.PlaintextSize)
            {
                LogInfo($"Mount reconciliation: '{entry.VirtualPath}' index size ({entry.PlaintextSize}) differed from authenticated FVB2 header ({store.LogicalLength}); updating index.");
                entry.PlaintextSize = store.LogicalLength;
                manifestUpdated = true;
            }

            if (hadWal && File.Exists(walPath))
                walFilesToCleanAfterManifestCommit.Add(walPath);
        }

        // Persist manifest.enc durably BEFORE deleting any recovered .wal journals!
        if (manifestUpdated)
            SaveManifestInternal();

        foreach (string walPath in walFilesToCleanAfterManifestCommit)
        {
            try { if (File.Exists(walPath)) File.Delete(walPath); } catch { }
        }
    }

    public void FlushAllOpenFiles()
    {
        lock (_fsLock)
        {
            foreach (var handle in _openBlobs.Values)
            {
                try { handle.Store.Flush(); } catch { }
            }
            if (_manifestDirty)
                SaveManifestInternal();
        }
    }

    private void EnsureRootEntry()
    {
        if (!_manifest.Entries.ContainsKey("\\"))
        {
            long now = DateTime.UtcNow.ToFileTimeUtc();
            _manifest.Entries["\\"] = new VaultEntry
            {
                VirtualPath = "\\",
                IsDirectory = true,
                FileIndex = 1,
                FileAttributes = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
                CreationTimeUtcFileTime = now,
                LastAccessTimeUtcFileTime = now,
                LastWriteTimeUtcFileTime = now,
                ChangeTimeUtcFileTime = now
            };
        }
        else if (_manifest.Entries["\\"].FileIndex == 0)
        {
            _manifest.Entries["\\"].FileIndex = 1;
        }
    }

    private static byte[] BuildCurrentUserSecurityDescriptor()
    {
        var sid = WindowsIdentity.GetCurrent().User
                  ?? new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var sd = new CommonSecurityDescriptor(
            isContainer: true,
            isDS: false,
            flags: ControlFlags.DiscretionaryAclPresent,
            owner: sid,
            group: sid,
            systemAcl: null,
            discretionaryAcl: null);
        sd.DiscretionaryAcl!.AddAccess(
            AccessControlType.Allow,
            sid,
            unchecked((int)0x1F01FF),
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None);
        byte[] bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private void TouchActivity() => LastActivityUtc = DateTime.UtcNow;

    private string GetBlobPath(Guid blobId) => Path.Combine(_blobsDir, blobId.ToString("N") + ".fvb");

    public static bool TryNormalizePath(string path, out string normalized)
    {
        normalized = "\\";
        if (string.IsNullOrEmpty(path) || path == "\\" || path == "/")
            return true;

        string p = path.Replace('/', '\\');
        if (!p.StartsWith('\\'))
            p = "\\" + p;
        while (p.Length > 1 && p.EndsWith('\\'))
            p = p[..^1];

        string[] segments = p.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in segments)
        {
            if (seg == "." || seg == "..")
                return false;
        }

        normalized = "\\" + string.Join('\\', segments);
        return true;
    }

    private static string GetParentPath(string normalizedPath)
    {
        if (normalizedPath == "\\") return "\\";
        int idx = normalizedPath.LastIndexOf('\\');
        return idx <= 0 ? "\\" : normalizedPath[..idx];
    }

    private static string GetFileName(string normalizedPath)
    {
        if (normalizedPath == "\\") return string.Empty;
        int idx = normalizedPath.LastIndexOf('\\');
        return idx < 0 ? normalizedPath : normalizedPath[(idx + 1)..];
    }

    private ChunkedFileStore AcquireBlob(Guid blobId, bool createNew, VaultEntry? entry)
    {
        if (_openBlobs.TryGetValue(blobId, out var handle))
        {
            handle.RefCount++;
            return handle.Store;
        }

        string path = GetBlobPath(blobId);
        bool created = createNew || !File.Exists(path);
        ChunkedFileStore store = created
            ? ChunkedFileStore.CreateNew(path, blobId, _contentRootKey.Bytes)
            : ChunkedFileStore.OpenExisting(path, blobId, _contentRootKey.Bytes, expectedManifestLength: null);

        if (!created && entry != null && store.LogicalLength != entry.PlaintextSize)
        {
            LogInfo($"Open reconciliation: '{entry.VirtualPath}' index size ({entry.PlaintextSize}) differed from authenticated FVB2 header ({store.LogicalLength}); updating index.");
            entry.PlaintextSize = store.LogicalLength;
            MarkManifestDirty();
        }

        _openBlobs[blobId] = new OpenBlobHandle { Store = store, RefCount = 1 };
        return store;
    }

    private void ReleaseBlob(Guid blobId, bool markForDelete = false)
    {
        if (!_openBlobs.TryGetValue(blobId, out var handle))
        {
            if (markForDelete)
                DeleteBlobFilesInternal(blobId);
            return;
        }

        if (markForDelete)
            handle.DeleteOnFinalRelease = true;

        handle.RefCount--;
        if (handle.RefCount <= 0)
        {
            bool shouldDelete = handle.DeleteOnFinalRelease;
            handle.Store.Dispose();
            _openBlobs.Remove(blobId);
            if (shouldDelete)
                DeleteBlobFilesInternal(blobId);
        }
    }

    private void DeleteBlobFilesInternal(Guid blobId)
    {
        _pendingWalCleanupBlobs.Remove(blobId);
        string blobPath = GetBlobPath(blobId);
        try { if (File.Exists(blobPath)) File.Delete(blobPath); } catch { }
        try { if (File.Exists(blobPath + ".wal")) File.Delete(blobPath + ".wal"); } catch { }
    }

    private static void FillFileInfo(VaultEntry entry, out FspFileInfo info)
    {
        info = default;
        uint baseAttrs = entry.FileAttributes != 0
            ? entry.FileAttributes
            : (entry.IsDirectory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE);
        info.FileAttributes = baseAttrs | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
        info.ReparseTag = 0;
        info.FileSize = entry.IsDirectory ? 0UL : (ulong)Math.Max(0, entry.PlaintextSize);
        info.AllocationSize = (info.FileSize + 4095UL) / 4096UL * 4096UL;
        info.CreationTime = (ulong)entry.CreationTimeUtcFileTime;
        info.LastAccessTime = (ulong)entry.LastAccessTimeUtcFileTime;
        info.LastWriteTime = (ulong)entry.LastWriteTimeUtcFileTime;
        info.ChangeTime = (ulong)entry.ChangeTimeUtcFileTime;
        info.IndexNumber = entry.FileIndex != 0 ? entry.FileIndex : 1UL;
        info.HardLinks = 0;
        info.EaSize = 0;
    }

    private void SaveManifestInternal()
    {
        try { _manifestDebounceTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { }

        VaultCrypto.SaveEncryptedManifest(_manifestPath, _manifest, _manifestKey.Bytes, _vaultId);
        _manifestDirty = false;

        if (_pendingWalCleanupBlobs.Count > 0)
        {
            foreach (Guid blobId in _pendingWalCleanupBlobs)
            {
                if (_openBlobs.TryGetValue(blobId, out var handle))
                {
                    handle.Store.CompletePendingWalCleanup();
                }
                else
                {
                    string walPath = GetBlobPath(blobId) + ".wal";
                    try { if (File.Exists(walPath)) File.Delete(walPath); } catch { }
                }
            }
            _pendingWalCleanupBlobs.Clear();
        }
    }

    public override Int32 Init(Object Host)
    {
        var host = (FileSystemHost)Host;
        host.SectorSize = 4096;
        host.SectorsPerAllocationUnit = 1;
        host.MaxComponentLength = 255;
        host.FileInfoTimeout = 1000;
        host.CaseSensitiveSearch = false;
        host.CasePreservedNames = true;
        host.UnicodeOnDisk = true;
        host.PersistentAcls = false;
        host.PostCleanupWhenModifiedOnly = false;
        host.PassQueryDirectoryPattern = false;
        host.FileSystemName = "FolderVault";
        return STATUS_SUCCESS;
    }

    public override Int32 GetVolumeInfo(out VolumeInfo VolumeInfo)
    {
        TouchActivity();
        VolumeInfo = default;
        try
        {
            var drive = new DriveInfo(Path.GetPathRoot(_vaultStoreDir)!);
            VolumeInfo.TotalSize = (ulong)drive.TotalSize;
            VolumeInfo.FreeSize = (ulong)drive.AvailableFreeSpace;
        }
        catch
        {
            VolumeInfo.TotalSize = 100UL * 1024 * 1024 * 1024;
            VolumeInfo.FreeSize = 50UL * 1024 * 1024 * 1024;
        }
        VolumeInfo.SetVolumeLabel(_volumeLabel);
        return STATUS_SUCCESS;
    }

    public override Int32 GetSecurityByName(String FileName, out UInt32 FileAttributes, ref Byte[] SecurityDescriptor)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileAttributes = 0;
            if (!TryNormalizePath(FileName, out string norm))
                return STATUS_OBJECT_NAME_INVALID;

            if (!_manifest.Entries.TryGetValue(norm, out var entry))
            {
                string parent = GetParentPath(norm);
                return _manifest.Entries.ContainsKey(parent)
                    ? STATUS_OBJECT_NAME_NOT_FOUND
                    : STATUS_OBJECT_PATH_NOT_FOUND;
            }

            FileAttributes = entry.FileAttributes | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
            if (SecurityDescriptor != null)
                SecurityDescriptor = _defaultSecurityDescriptor;
            return STATUS_SUCCESS;
        }
    }

    public override Int32 Create(
        String FileName,
        UInt32 CreateOptions,
        UInt32 GrantedAccess,
        UInt32 FileAttributes,
        Byte[] SecurityDescriptor,
        UInt64 AllocationSize,
        out Object FileNode,
        out Object FileDesc,
        out FspFileInfo FileInfo,
        out String NormalizedName)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileNode = null!;
            FileDesc = null!;
            FileInfo = default;
            NormalizedName = null!;

            if (!TryNormalizePath(FileName, out string norm))
                return STATUS_OBJECT_NAME_INVALID;
            if (_manifest.Entries.ContainsKey(norm))
                return STATUS_OBJECT_NAME_COLLISION;

            string parent = GetParentPath(norm);
            if (!_manifest.Entries.TryGetValue(parent, out var parentEntry) || !parentEntry.IsDirectory)
                return STATUS_OBJECT_PATH_NOT_FOUND;

            bool isDir = (CreateOptions & FILE_DIRECTORY_FILE) != 0;
            long now = DateTime.UtcNow.ToFileTimeUtc();

            uint attrs = isDir
                ? (FileAttributes | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
                : (((FileAttributes & ~FILE_ATTRIBUTE_DIRECTORY) == 0 ? FILE_ATTRIBUTE_ARCHIVE : (FileAttributes & ~FILE_ATTRIBUTE_DIRECTORY)) | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);

            var entry = new VaultEntry
            {
                VirtualPath = norm,
                IsDirectory = isDir,
                BlobId = isDir ? Guid.Empty : Guid.NewGuid(),
                FileIndex = _manifest.AllocateFileIndex(),
                PlaintextSize = 0,
                FileAttributes = attrs,
                CreationTimeUtcFileTime = now,
                LastAccessTimeUtcFileTime = now,
                LastWriteTimeUtcFileTime = now,
                ChangeTimeUtcFileTime = now
            };

            if (!isDir)
                AcquireBlob(entry.BlobId, createNew: true, entry: entry);

            _manifest.Entries[norm] = entry;
            parentEntry.LastWriteTimeUtcFileTime = now;
            MarkManifestDirty();

            var ctx = new OpenFileContext
            {
                VirtualPath = norm,
                IsDirectory = isDir,
                BlobId = entry.BlobId,
                DeleteOnClose = (CreateOptions & FILE_DELETE_ON_CLOSE) != 0
            };
            _activeContexts.Add(ctx);

            FileNode = ctx;
            FileDesc = ctx;
            NormalizedName = norm;
            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public override Int32 Open(
        String FileName,
        UInt32 CreateOptions,
        UInt32 GrantedAccess,
        out Object FileNode,
        out Object FileDesc,
        out FspFileInfo FileInfo,
        out String NormalizedName)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileNode = null!;
            FileDesc = null!;
            FileInfo = default;
            NormalizedName = null!;

            if (!TryNormalizePath(FileName, out string norm))
                return STATUS_OBJECT_NAME_INVALID;
            if (!_manifest.Entries.TryGetValue(norm, out var entry))
                return STATUS_OBJECT_NAME_NOT_FOUND;

            if ((CreateOptions & FILE_DIRECTORY_FILE) != 0 && !entry.IsDirectory)
                return STATUS_NOT_A_DIRECTORY;
            if ((CreateOptions & FILE_NON_DIRECTORY_FILE) != 0 && entry.IsDirectory)
                return STATUS_FILE_IS_A_DIRECTORY;

            if (!entry.IsDirectory)
                AcquireBlob(entry.BlobId, createNew: false, entry: entry);

            var ctx = new OpenFileContext
            {
                VirtualPath = entry.VirtualPath,
                IsDirectory = entry.IsDirectory,
                BlobId = entry.BlobId,
                DeleteOnClose = (CreateOptions & FILE_DELETE_ON_CLOSE) != 0
            };
            _activeContexts.Add(ctx);

            FileNode = ctx;
            FileDesc = ctx;
            NormalizedName = entry.VirtualPath;
            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public override Int32 Overwrite(
        Object FileNode,
        Object FileDesc,
        UInt32 FileAttributes,
        Boolean ReplaceFileAttributes,
        UInt64 AllocationSize,
        out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            var ctx = (OpenFileContext)FileDesc;
            FileInfo = default;
            if (!_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                return STATUS_OBJECT_NAME_NOT_FOUND;
            if (entry.IsDirectory)
                return STATUS_FILE_IS_A_DIRECTORY;

            OpenBlobHandle? handle = null;
            if (_openBlobs.TryGetValue(entry.BlobId, out handle))
                handle.Store.SetLength(0, deferWalCleanup: true);

            long now = DateTime.UtcNow.ToFileTimeUtc();
            entry.PlaintextSize = 0;
            entry.FileAttributes = (ReplaceFileAttributes
                ? (FileAttributes | FILE_ATTRIBUTE_ARCHIVE)
                : (entry.FileAttributes | FileAttributes | FILE_ATTRIBUTE_ARCHIVE)) | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
            entry.LastWriteTimeUtcFileTime = now;
            entry.ChangeTimeUtcFileTime = now;
            ctx.Modified = true;
            SaveManifestInternal();
            handle?.Store.CompletePendingWalCleanup();

            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public override Int32 Read(
        Object FileNode,
        Object FileDesc,
        IntPtr Buffer,
        UInt64 Offset,
        UInt32 Length,
        out UInt32 BytesTransferred)
    {
        TouchActivity();
        lock (_fsLock)
        {
            BytesTransferred = 0;
            var ctx = (OpenFileContext)FileDesc;
            if (ctx.IsDirectory) return STATUS_FILE_IS_A_DIRECTORY;
            if (!_openBlobs.TryGetValue(ctx.BlobId, out var handle)) return STATUS_INVALID_HANDLE;
            if ((long)Offset >= handle.Store.LogicalLength) return STATUS_END_OF_FILE;

            byte[] temp = new byte[Length];
            try
            {
                int read = handle.Store.Read((long)Offset, temp);
                if (read <= 0) return STATUS_END_OF_FILE;
                Marshal.Copy(temp, 0, Buffer, read);
                BytesTransferred = (uint)read;
                return STATUS_SUCCESS;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(temp);
            }
        }
    }

    public override Int32 Write(
        Object FileNode,
        Object FileDesc,
        IntPtr Buffer,
        UInt64 Offset,
        UInt32 Length,
        Boolean WriteToEndOfFile,
        Boolean ConstrainedIo,
        out UInt32 BytesTransferred,
        out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            BytesTransferred = 0;
            FileInfo = default;
            var ctx = (OpenFileContext)FileDesc;
            if (ctx.IsDirectory) return STATUS_FILE_IS_A_DIRECTORY;
            if (!_openBlobs.TryGetValue(ctx.BlobId, out var handle) ||
                !_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                return STATUS_INVALID_HANDLE;

            long writeOffset = WriteToEndOfFile ? handle.Store.LogicalLength : (long)Offset;
            long writeLen = Length;

            if (ConstrainedIo)
            {
                if (writeOffset >= handle.Store.LogicalLength)
                {
                    FillFileInfo(entry, out FileInfo);
                    return STATUS_SUCCESS;
                }
                if (writeOffset + writeLen > handle.Store.LogicalLength)
                    writeLen = handle.Store.LogicalLength - writeOffset;
            }

            if (writeLen <= 0)
            {
                FillFileInfo(entry, out FileInfo);
                return STATUS_SUCCESS;
            }

            bool willExtend = (writeOffset + writeLen) > handle.Store.LogicalLength;
            byte[] temp = new byte[writeLen];
            try
            {
                Marshal.Copy(Buffer, temp, 0, (int)writeLen);
                int written = handle.Store.Write(writeOffset, temp, deferWalCleanup: willExtend);
                BytesTransferred = (uint)written;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(temp);
            }

            if (willExtend)
                _pendingWalCleanupBlobs.Add(entry.BlobId);

            long now = DateTime.UtcNow.ToFileTimeUtc();
            entry.PlaintextSize = handle.Store.LogicalLength;
            entry.LastWriteTimeUtcFileTime = now;
            entry.ChangeTimeUtcFileTime = now;
            ctx.Modified = true;
            MarkManifestDirty();

            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public override Int32 Flush(Object FileNode, Object FileDesc, out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileInfo = default;
            if (FileDesc is OpenFileContext ctx)
            {
                if (!ctx.IsDirectory && _openBlobs.TryGetValue(ctx.BlobId, out var handle))
                    handle.Store.Flush();
                if (_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                    FillFileInfo(entry, out FileInfo);
            }

            if (_manifestDirty)
                SaveManifestInternal();

            return STATUS_SUCCESS;
        }
    }

    public override Int32 GetFileInfo(Object FileNode, Object FileDesc, out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileInfo = default;
            var ctx = (OpenFileContext)FileDesc;
            if (!_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                return STATUS_OBJECT_NAME_NOT_FOUND;

            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public override Int32 SetBasicInfo(
        Object FileNode,
        Object FileDesc,
        UInt32 FileAttributes,
        UInt64 CreationTime,
        UInt64 LastAccessTime,
        UInt64 LastWriteTime,
        UInt64 ChangeTime,
        out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileInfo = default;
            var ctx = (OpenFileContext)FileDesc;
            if (!_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                return STATUS_OBJECT_NAME_NOT_FOUND;

            if (FileAttributes != unchecked((uint)-1) && FileAttributes != 0)
            {
                entry.FileAttributes = (entry.IsDirectory
                    ? (FileAttributes | FILE_ATTRIBUTE_DIRECTORY)
                    : (FileAttributes & ~FILE_ATTRIBUTE_DIRECTORY)) | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
            }
            if (CreationTime != 0) entry.CreationTimeUtcFileTime = (long)CreationTime;
            if (LastAccessTime != 0) entry.LastAccessTimeUtcFileTime = (long)LastAccessTime;
            if (LastWriteTime != 0) entry.LastWriteTimeUtcFileTime = (long)LastWriteTime;
            if (ChangeTime != 0) entry.ChangeTimeUtcFileTime = (long)ChangeTime;

            MarkManifestDirty();
            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public override Int32 SetFileSize(
        Object FileNode,
        Object FileDesc,
        UInt64 NewSize,
        Boolean SetAllocationSize,
        out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileInfo = default;
            var ctx = (OpenFileContext)FileDesc;
            if (ctx.IsDirectory) return STATUS_FILE_IS_A_DIRECTORY;
            if (!_openBlobs.TryGetValue(ctx.BlobId, out var handle) ||
                !_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                return STATUS_INVALID_HANDLE;

            if (!SetAllocationSize || (long)NewSize < handle.Store.LogicalLength)
            {
                handle.Store.SetLength((long)NewSize, deferWalCleanup: true);
                entry.PlaintextSize = handle.Store.LogicalLength;
                entry.LastWriteTimeUtcFileTime = DateTime.UtcNow.ToFileTimeUtc();
                ctx.Modified = true;
                SaveManifestInternal();
                handle.Store.CompletePendingWalCleanup();
            }

            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public override Int32 CanDelete(Object FileNode, Object FileDesc, String FileName)
    {
        TouchActivity();
        lock (_fsLock)
        {
            if (!TryNormalizePath(FileName, out string norm))
                return STATUS_OBJECT_NAME_INVALID;
            if (norm == "\\") return STATUS_CANNOT_DELETE;
            if (!_manifest.Entries.TryGetValue(norm, out var entry))
                return STATUS_OBJECT_NAME_NOT_FOUND;

            if (entry.IsDirectory)
            {
                string prefix = norm + "\\";
                if (_manifest.Entries.Keys.Any(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                    return STATUS_DIRECTORY_NOT_EMPTY;
            }

            return STATUS_SUCCESS;
        }
    }

    public override Int32 SetDelete(Object FileNode, Object FileDesc, String FileName, Boolean DeleteFile)
    {
        TouchActivity();
        lock (_fsLock)
        {
            if (DeleteFile)
            {
                int check = CanDelete(FileNode, FileDesc, FileName);
                if (check != STATUS_SUCCESS) return check;
            }

            var ctx = (OpenFileContext)FileDesc;
            ctx.DeleteOnClose = DeleteFile;
            return STATUS_SUCCESS;
        }
    }

    public override Int32 Rename(
        Object FileNode,
        Object FileDesc,
        String FileName,
        String NewFileName,
        Boolean ReplaceIfExists)
    {
        TouchActivity();
        lock (_fsLock)
        {
            if (!TryNormalizePath(FileName, out string oldNorm) || !TryNormalizePath(NewFileName, out string newNorm))
                return STATUS_OBJECT_NAME_INVALID;

            if (oldNorm == "\\") return STATUS_ACCESS_DENIED;
            if (!_manifest.Entries.TryGetValue(oldNorm, out var entry))
                return STATUS_OBJECT_NAME_NOT_FOUND;

            string newParent = GetParentPath(newNorm);
            if (!_manifest.Entries.TryGetValue(newParent, out var parentEntry) || !parentEntry.IsDirectory)
                return STATUS_OBJECT_PATH_NOT_FOUND;

            if (!oldNorm.Equals(newNorm, StringComparison.OrdinalIgnoreCase) &&
                _manifest.Entries.TryGetValue(newNorm, out var existingTarget))
            {
                if (!ReplaceIfExists) return STATUS_OBJECT_NAME_COLLISION;
                if (existingTarget.IsDirectory) return STATUS_ACCESS_DENIED;

                _manifest.Entries.Remove(newNorm);
                if (existingTarget.BlobId != Guid.Empty)
                {
                    if (_openBlobs.TryGetValue(existingTarget.BlobId, out var openTarget))
                        openTarget.DeleteOnFinalRelease = true;
                    else
                        DeleteBlobFilesInternal(existingTarget.BlobId);
                }
            }

            string oldPrefix = oldNorm + "\\";
            if (entry.IsDirectory)
            {
                var toMove = _manifest.Entries
                    .Where(kv => kv.Key.Equals(oldNorm, StringComparison.OrdinalIgnoreCase) ||
                                 kv.Key.StartsWith(oldPrefix, StringComparison.OrdinalIgnoreCase))
                    .ToList();

                foreach (var kv in toMove) _manifest.Entries.Remove(kv.Key);
                foreach (var kv in toMove)
                {
                    string updatedPath = kv.Key.Equals(oldNorm, StringComparison.OrdinalIgnoreCase)
                        ? newNorm
                        : newNorm + kv.Key[oldNorm.Length..];
                    kv.Value.VirtualPath = updatedPath;
                    _manifest.Entries[updatedPath] = kv.Value;
                }

                foreach (var openCtx in _activeContexts)
                {
                    if (openCtx.VirtualPath.Equals(oldNorm, StringComparison.OrdinalIgnoreCase))
                        openCtx.VirtualPath = newNorm;
                    else if (openCtx.VirtualPath.StartsWith(oldPrefix, StringComparison.OrdinalIgnoreCase))
                        openCtx.VirtualPath = newNorm + openCtx.VirtualPath[oldNorm.Length..];
                }
            }
            else
            {
                _manifest.Entries.Remove(oldNorm);
                entry.VirtualPath = newNorm;
                _manifest.Entries[newNorm] = entry;

                foreach (var openCtx in _activeContexts)
                {
                    if (openCtx.VirtualPath.Equals(oldNorm, StringComparison.OrdinalIgnoreCase))
                        openCtx.VirtualPath = newNorm;
                }
            }

            SaveManifestInternal();
            return STATUS_SUCCESS;
        }
    }

    public override Int32 GetSecurity(Object FileNode, Object FileDesc, ref Byte[] SecurityDescriptor)
    {
        SecurityDescriptor = _defaultSecurityDescriptor;
        return STATUS_SUCCESS;
    }

    public override Int32 SetSecurity(Object FileNode, Object FileDesc, AccessControlSections Sections, Byte[] SecurityDescriptor)
        => STATUS_SUCCESS;

    public override void Cleanup(Object FileNode, Object FileDesc, String FileName, UInt32 Flags)
    {
        TouchActivity();
        lock (_fsLock)
        {
            var ctx = (OpenFileContext)FileDesc;
            // Mark cleaned up when the app closes its handle; Windows may delay Close() for cache teardown.
            ctx.CleanedUp = true;
            if ((Flags & FSP_CLEANUP_DELETE) != 0 || ctx.DeleteOnClose)
            {
                if (_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                {
                    if (!entry.IsDirectory ||
                        !_manifest.Entries.Keys.Any(k => k.StartsWith(ctx.VirtualPath + "\\", StringComparison.OrdinalIgnoreCase)))
                    {
                        _manifest.Entries.Remove(ctx.VirtualPath);
                        if (!entry.IsDirectory && ctx.BlobId != Guid.Empty)
                        {
                            Guid idToRelease = ctx.BlobId;
                            _pendingWalCleanupBlobs.Remove(idToRelease);
                            try { ReleaseBlob(idToRelease, markForDelete: true); }
                            finally { ctx.BlobId = Guid.Empty; }
                        }
                        SaveManifestInternal();
                    }
                }
                return;
            }

            if (_manifest.Entries.TryGetValue(ctx.VirtualPath, out var modEntry))
            {
                long now = DateTime.UtcNow.ToFileTimeUtc();
                bool changed = ctx.Modified;
                if ((Flags & FSP_CLEANUP_SET_ARCHIVE_BIT) != 0 && !modEntry.IsDirectory)
                {
                    modEntry.FileAttributes |= FILE_ATTRIBUTE_ARCHIVE;
                    changed = true;
                }
                if ((Flags & FSP_CLEANUP_SET_LAST_ACCESS_TIME) != 0)
                {
                    modEntry.LastAccessTimeUtcFileTime = now;
                    changed = true;
                }
                if ((Flags & FSP_CLEANUP_SET_LAST_WRITE_TIME) != 0)
                {
                    modEntry.LastWriteTimeUtcFileTime = now;
                    changed = true;
                }
                if ((Flags & FSP_CLEANUP_SET_CHANGE_TIME) != 0)
                {
                    modEntry.ChangeTimeUtcFileTime = now;
                    changed = true;
                }
                if (changed)
                    _manifestDirty = true;
            }

            if (_manifestDirty)
                SaveManifestInternal();
        }
    }

    public override void Close(Object FileNode, Object FileDesc)
    {
        lock (_fsLock)
        {
            if (FileDesc is OpenFileContext ctx)
            {
                _activeContexts.Remove(ctx);
                if (!ctx.IsDirectory && ctx.BlobId != Guid.Empty)
                {
                    Guid id = ctx.BlobId;
                    ctx.BlobId = Guid.Empty;
                    ReleaseBlob(id, markForDelete: false);
                }
                if (_manifestDirty)
                    SaveManifestInternal();
            }
        }
    }

    public override Boolean ReadDirectoryEntry(
        Object FileNode,
        Object FileDesc,
        String Pattern,
        String Marker,
        ref Object Context,
        out String FileName,
        out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            FileName = null!;
            FileInfo = default;

            var ctx = (OpenFileContext)FileDesc;
            if (!ctx.IsDirectory || !_manifest.Entries.TryGetValue(ctx.VirtualPath, out var dirEntry))
                return false;

            if (Context == null)
            {
                var items = new List<(string Name, VaultEntry Entry)>();
                if (ctx.VirtualPath != "\\")
                {
                    items.Add((".", dirEntry));
                    string parentPath = GetParentPath(ctx.VirtualPath);
                    items.Add(("..", _manifest.Entries.GetValueOrDefault(parentPath, dirEntry)));
                }

                string prefix = ctx.VirtualPath == "\\" ? "\\" : ctx.VirtualPath + "\\";
                foreach (var kv in _manifest.Entries)
                {
                    if (kv.Key == "\\") continue;
                    if (!kv.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                    string remainder = kv.Key[prefix.Length..];
                    if (remainder.Contains('\\')) continue;
                    items.Add((remainder, kv.Value));
                }

                items.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name));

                int startIndex = 0;
                if (!string.IsNullOrEmpty(Marker))
                {
                    startIndex = items.FindIndex(i => StringComparer.OrdinalIgnoreCase.Compare(i.Name, Marker) > 0);
                    if (startIndex < 0) startIndex = items.Count;
                }

                Context = new DirEnumState { Items = items, Index = startIndex };
            }

            var state = (DirEnumState)Context;
            if (state.Index >= state.Items.Count)
                return false;

            var current = state.Items[state.Index++];
            FileName = current.Name;
            FillFileInfo(current.Entry, out FileInfo);
            return true;
        }
    }

    private sealed class DirEnumState
    {
        public required List<(string Name, VaultEntry Entry)> Items { get; init; }
        public int Index { get; set; }
    }

    public override Int32 GetDirInfoByName(
        Object FileNode,
        Object FileDesc,
        String FileName,
        out String NormalizedName,
        out FspFileInfo FileInfo)
    {
        TouchActivity();
        lock (_fsLock)
        {
            NormalizedName = null!;
            FileInfo = default;

            var ctx = (OpenFileContext)FileDesc;
            string childPath = ctx.VirtualPath == "\\"
                ? "\\" + FileName
                : ctx.VirtualPath + "\\" + FileName;
            if (!TryNormalizePath(childPath, out string norm))
                return STATUS_OBJECT_NAME_INVALID;

            if (!_manifest.Entries.TryGetValue(norm, out var entry))
                return STATUS_OBJECT_NAME_NOT_FOUND;

            NormalizedName = GetFileName(entry.VirtualPath);
            FillFileInfo(entry, out FileInfo);
            return STATUS_SUCCESS;
        }
    }

    public void Dispose()
    {
        lock (_fsLock)
        {
            if (_disposed) return;
            _disposed = true;
            try { _manifestDebounceTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan); }
            catch (ObjectDisposedException) { }

            foreach (var handle in _openBlobs.Values)
            {
                try { handle.Store.Dispose(); } catch { }
            }
            _openBlobs.Clear();
            _activeContexts.Clear();

            if (_manifestDirty)
            {
                try { SaveManifestInternal(); } catch { }
            }

            _manifestKey.Dispose();
            _contentRootKey.Dispose();
        }
        _manifestDebounceTimer.Dispose();
    }
}

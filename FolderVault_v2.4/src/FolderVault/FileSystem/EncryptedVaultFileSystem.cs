using System.Buffers;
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

    private const int GroupCommitIntervalMs = 350;
    private const int GroupCommitBatchMaxFiles = 512;
    private const int GroupCommitBatchMaxBytes = 4 * 1024 * 1024;
    private const int GroupWalMaxBlobBytes = 256 * 1024;
    private const int MaxGcwalFilesBeforeCheckpoint = 256;
    private const int MaxGcwalBytesBeforeCheckpoint = 32 * 1024 * 1024;

    private readonly VaultManifest _manifest;
    private readonly Dictionary<string, Dictionary<string, VaultEntry>> _childrenByDir = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<(string Name, VaultEntry Entry)>> _dirListingCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<Guid> _liveBlobIds = new();
    private readonly Dictionary<Guid, OpenBlobHandle> _openBlobs = new();
    private readonly HashSet<OpenFileContext> _activeContexts = new();
    private readonly HashSet<Guid> _pendingWalCleanupBlobs = new();
    private readonly HashSet<Guid> _pendingNewUnclosedBlobs = new();
    private readonly Dictionary<Guid, byte[]> _pendingGcwalBlobs = new();
    private readonly Dictionary<string, VaultEntry> _pendingManifestUpserts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _pendingManifestDeletes = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<Guid> _gcwalResidentBlobs = new();
    private readonly System.Threading.Timer _groupCommitTimer;
    private long _pendingGcwalBytes;
    private long _gcwalTotalBytes;
    private long _highestUncheckpointedGcwalSeq;
    private int _gcwalFileCount;
    private bool _timerArmed;
    private bool _manifestDirty;
    private bool _disposed;

    private long _createTicks, _createCalls;
    private long _openTicks, _openCalls;
    private long _writeTicks, _writeCalls;
    private long _cleanupTicks, _cleanupCalls;
    private long _closeTicks, _closeCalls;
    private long _getSecurityByNameTicks, _getSecurityByNameCalls;
    private long _readDirectoryTicks, _readDirectoryCalls;
    private long _overwriteTicks, _overwriteCalls;
    private long _groupCommitFlushTicks, _groupCommitFlushCalls;
    private long _checkpointTicks, _checkpointCalls;

    public readonly record struct CallbackTimingStat(long Calls, double ElapsedMs);

    public sealed record FileSystemCallbackTimings(
        CallbackTimingStat Create,
        CallbackTimingStat Open,
        CallbackTimingStat Write,
        CallbackTimingStat Cleanup,
        CallbackTimingStat Close,
        CallbackTimingStat GetSecurityByName,
        CallbackTimingStat ReadDirectory,
        CallbackTimingStat Overwrite,
        CallbackTimingStat GroupCommitFlush,
        CallbackTimingStat Checkpoint);

    public FileSystemCallbackTimings TakeAndResetTimings() => new(
        Create: TakeTiming(ref _createTicks, ref _createCalls),
        Open: TakeTiming(ref _openTicks, ref _openCalls),
        Write: TakeTiming(ref _writeTicks, ref _writeCalls),
        Cleanup: TakeTiming(ref _cleanupTicks, ref _cleanupCalls),
        Close: TakeTiming(ref _closeTicks, ref _closeCalls),
        GetSecurityByName: TakeTiming(ref _getSecurityByNameTicks, ref _getSecurityByNameCalls),
        ReadDirectory: TakeTiming(ref _readDirectoryTicks, ref _readDirectoryCalls),
        Overwrite: TakeTiming(ref _overwriteTicks, ref _overwriteCalls),
        GroupCommitFlush: TakeTiming(ref _groupCommitFlushTicks, ref _groupCommitFlushCalls),
        Checkpoint: TakeTiming(ref _checkpointTicks, ref _checkpointCalls));

    private static void RecordTiming(ref long ticksField, ref long callsField, long startTimestamp)
    {
        Interlocked.Add(ref ticksField, Stopwatch.GetTimestamp() - startTimestamp);
        Interlocked.Increment(ref callsField);
    }

    private static CallbackTimingStat TakeTiming(ref long ticksField, ref long callsField)
    {
        long ticks = Interlocked.Exchange(ref ticksField, 0);
        long calls = Interlocked.Exchange(ref callsField, 0);
        return new CallbackTimingStat(calls, ticks * 1000.0 / Stopwatch.Frequency);
    }

    private sealed class DirEntryNameComparer : IComparer<(string Name, VaultEntry Entry)>
    {
        public static readonly DirEntryNameComparer Instance = new();
        public int Compare((string Name, VaultEntry Entry) x, (string Name, VaultEntry Entry) y)
            => StringComparer.OrdinalIgnoreCase.Compare(x.Name, y.Name);
    }

    public IReadOnlyList<RejectedGroupBatch> RejectedGroupBatches { get; private set; } = Array.Empty<RejectedGroupBatch>();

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
        _groupCommitTimer = new System.Threading.Timer(
            OnGroupCommitTick,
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
            _manifest = new VaultManifest
            {
                MetadataMacRequired = true,
                MinMetadataFormatVersion = VaultCrypto.AuthenticatedFormatVersion
            };
            EnsureRootEntry();
            SaveManifestInternal();
        }

        EnsureRootEntry();
        RecoverPendingJournalsInternal();
        RebuildDirectoryIndexesLocked();
    }

    private void LogInfo(string message)
    {
        Trace.TraceInformation(message);
        try { _log?.Invoke(message); } catch { }
    }

    private void ArmGroupCommitTimerLocked()
    {
        if (_disposed || _timerArmed) return;
        _timerArmed = true;
        try { _groupCommitTimer.Change(TimeSpan.FromMilliseconds(GroupCommitIntervalMs), Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { _timerArmed = false; }
    }

    private void OnGroupCommitTick(object? state)
    {
        lock (_fsLock)
        {
            _timerArmed = false;
            if (_disposed) return;
            if (_manifestDirty || _pendingGcwalBlobs.Count > 0 || _pendingManifestDeletes.Count > 0 || _pendingManifestUpserts.Count > 0)
            {
                try
                {
                    FlushGroupCommitLocked();
                }
                catch (Exception ex)
                {
                    LogInfo($"Group commit flush failed ({ex.GetType().Name}): {ex.Message}");
                    FolderVault.Services.SafeExceptionLogger.Log("EncryptedVaultFileSystem.OnGroupCommitTick", ex);
                }
            }
        }
    }

    private void SetPendingGcwalBlobLocked(Guid blobId, byte[] rawFvb)
    {
        if (_pendingGcwalBlobs.TryGetValue(blobId, out var prev))
        {
            _pendingGcwalBytes -= prev.Length;
            CryptographicOperations.ZeroMemory(prev);
        }
        _pendingGcwalBlobs[blobId] = rawFvb;
        _pendingGcwalBytes += rawFvb.Length;
    }

    private void RemovePendingGcwalBlobLocked(Guid blobId)
    {
        if (_pendingGcwalBlobs.Remove(blobId, out var prev))
        {
            _pendingGcwalBytes -= prev.Length;
            CryptographicOperations.ZeroMemory(prev);
        }
    }

    private void RecordManifestUpsertLocked(VaultEntry entry)
    {
        if (!entry.IsDirectory && _pendingNewUnclosedBlobs.Contains(entry.BlobId))
            return;
        _pendingManifestUpserts[entry.VirtualPath] = CloneEntry(entry);
    }

    private static VaultEntry CloneEntry(VaultEntry e) => new()
    {
        VirtualPath = e.VirtualPath,
        IsDirectory = e.IsDirectory,
        BlobId = e.BlobId,
        FileIndex = e.FileIndex,
        PlaintextSize = e.PlaintextSize,
        FileAttributes = e.FileAttributes,
        CreationTimeUtcFileTime = e.CreationTimeUtcFileTime,
        LastAccessTimeUtcFileTime = e.LastAccessTimeUtcFileTime,
        LastWriteTimeUtcFileTime = e.LastWriteTimeUtcFileTime,
        ChangeTimeUtcFileTime = e.ChangeTimeUtcFileTime
    };

    private void RecordManifestDeleteLocked(string virtualPath)
    {
        _pendingManifestUpserts.Remove(virtualPath);
        _pendingManifestDeletes.Add(virtualPath);
    }

    private void FlushGroupCommitLocked()
    {
        long swStart = Stopwatch.GetTimestamp();
        try
        {
            try { _groupCommitTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan); }
            catch (ObjectDisposedException) { }
            _timerArmed = false;

            var upsertsToWrite = new List<VaultEntry>(_pendingManifestUpserts.Count);
            foreach (var kv in _pendingManifestUpserts)
            {
                if (!kv.Value.IsDirectory && _pendingNewUnclosedBlobs.Contains(kv.Value.BlobId))
                    continue;
                upsertsToWrite.Add(kv.Value);
            }

            if (_pendingGcwalBlobs.Count > 0 || _pendingManifestDeletes.Count > 0 || upsertsToWrite.Count > 0)
            {
                string epoch = VaultGroupJournal.EnsureEpochInitialized(_manifest);
                long seq = Math.Max(_manifest.GroupJournalLastCheckpointedSeq + 1, _manifest.GroupJournalNextSeq);
                long batchBytes = VaultGroupJournal.WriteBatch(
                    _vaultStoreDir,
                    epoch,
                    seq,
                    _pendingGcwalBlobs,
                    _manifestKey.Bytes,
                    _vaultId,
                    _pendingManifestDeletes,
                    upsertsToWrite,
                    _manifest.NextFileIndex);

                _manifest.GroupJournalNextSeq = seq + 1;
                _highestUncheckpointedGcwalSeq = Math.Max(_highestUncheckpointedGcwalSeq, seq);
                if (batchBytes > 0)
                {
                    _gcwalFileCount++;
                    _gcwalTotalBytes += batchBytes;
                }

                foreach (var kv in _pendingGcwalBlobs)
                {
                    _gcwalResidentBlobs.Add(kv.Key);
                    CryptographicOperations.ZeroMemory(kv.Value);
                }
                _pendingGcwalBlobs.Clear();
                _pendingGcwalBytes = 0;

                _pendingManifestDeletes.Clear();
                foreach (var u in upsertsToWrite)
                    _pendingManifestUpserts.Remove(u.VirtualPath);

                CompletePendingWalCleanupBlobsLocked();
            }

            _manifestDirty = false;

            if (_gcwalFileCount >= MaxGcwalFilesBeforeCheckpoint || _gcwalTotalBytes >= MaxGcwalBytesBeforeCheckpoint)
                CheckpointGcwalToDiskLocked();
        }
        finally
        {
            RecordTiming(ref _groupCommitFlushTicks, ref _groupCommitFlushCalls, swStart);
        }
    }

    private void FlushBlobPathsParallel(List<string> blobPaths)
    {
        if (blobPaths.Count == 0)
            return;

        Parallel.ForEach(
            blobPaths,
            new ParallelOptions { MaxDegreeOfParallelism = Math.Min(8, Math.Max(2, Environment.ProcessorCount)) },
            blobPath =>
            {
                using var fs = new FileStream(blobPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite, 4096);
                fs.Flush(flushToDisk: true);
            });
    }

    private void CheckpointGcwalToDiskLocked()
    {
        if (_gcwalResidentBlobs.Count == 0 && _gcwalFileCount == 0)
            return;

        long swStart = Stopwatch.GetTimestamp();
        try
        {
            var toReopenAndFlush = new List<string>();
            foreach (Guid blobId in _gcwalResidentBlobs)
            {
                if (!_liveBlobIds.Contains(blobId))
                    continue;

                if (_openBlobs.TryGetValue(blobId, out var openHandle))
                {
                    openHandle.Store.Flush();
                    openHandle.Store.SuppressFlushOnDispose = false;
                }
                else
                {
                    string blobPath = GetBlobPath(blobId);
                    if (File.Exists(blobPath))
                        toReopenAndFlush.Add(blobPath);
                }
            }

            FlushBlobPathsParallel(toReopenAndFlush);

            if (_highestUncheckpointedGcwalSeq > _manifest.GroupJournalLastCheckpointedSeq)
                _manifest.GroupJournalLastCheckpointedSeq = _highestUncheckpointedGcwalSeq;
            if (_manifest.GroupJournalNextSeq <= _manifest.GroupJournalLastCheckpointedSeq)
                _manifest.GroupJournalNextSeq = _manifest.GroupJournalLastCheckpointedSeq + 1;

            SaveManifestInternal();
            _pendingManifestDeletes.Clear();
            _pendingManifestUpserts.Clear();

            _gcwalResidentBlobs.Clear();
            _gcwalFileCount = 0;
            _gcwalTotalBytes = 0;
            VaultGroupJournal.DeleteAppliedBatchFiles(_vaultStoreDir);
        }
        finally
        {
            RecordTiming(ref _checkpointTicks, ref _checkpointCalls, swStart);
        }
    }

    /// <summary>
    /// v2.2 Fix #2 + v2.5 P2 + v2.6 2A-2/2A-11 reconciliation: Replays any verified contiguous group
    /// write-ahead batches (rejecting and reporting stale/renamed/tampered batches), then replays per-blob
    /// .wal files onto .fvb with keepWalOnRecovery=true and reconciles manifest.enc BEFORE deleting applied logs.
    /// </summary>
    private void RecoverPendingJournalsInternal()
    {
        var replay = VaultGroupJournal.ReplayPendingIfAny(_vaultStoreDir, _manifest, _manifestKey.Bytes, _vaultId, LogInfo);
        RejectedGroupBatches = replay.Rejected;

        bool manifestUpdated = replay.AppliedWalPaths.Count > 0 || replay.HighestAppliedSeq > 0;
        if (string.IsNullOrWhiteSpace(_manifest.GroupJournalEpoch))
        {
            VaultGroupJournal.EnsureEpochInitialized(_manifest);
            manifestUpdated = true;
        }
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

        VaultGroupJournal.DeleteAppliedBatchFiles(_vaultStoreDir, replay.AppliedWalPaths);

        foreach (string walPath in walFilesToCleanAfterManifestCommit)
        {
            try { if (File.Exists(walPath)) File.Delete(walPath); } catch { }
        }
    }

    public void FlushAllOpenFiles()
    {
        lock (_fsLock)
        {
            try { _groupCommitTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan); }
            catch (ObjectDisposedException) { }
            _timerArmed = false;

            foreach (var handle in _openBlobs.Values)
            {
                try
                {
                    handle.Store.Flush();
                    handle.Store.SuppressFlushOnDispose = false;
                }
                catch { }
            }

            if (_pendingNewUnclosedBlobs.Count > 0)
            {
                _pendingNewUnclosedBlobs.Clear();
                _manifestDirty = true;
            }

            if (_pendingGcwalBlobs.Count > 0)
            {
                var pendingPaths = new List<string>();
                foreach (var kv in _pendingGcwalBlobs)
                {
                    if (!_openBlobs.ContainsKey(kv.Key))
                    {
                        string path = GetBlobPath(kv.Key);
                        if (File.Exists(path))
                            pendingPaths.Add(path);
                    }
                    CryptographicOperations.ZeroMemory(kv.Value);
                }
                FlushBlobPathsParallel(pendingPaths);
                _pendingGcwalBlobs.Clear();
                _pendingGcwalBytes = 0;
                _manifestDirty = true;
            }

            CheckpointGcwalToDiskLocked();

            if (_manifestDirty || _pendingManifestDeletes.Count > 0 || _pendingManifestUpserts.Count > 0)
            {
                SaveManifestInternal();
                _pendingManifestDeletes.Clear();
                _pendingManifestUpserts.Clear();
            }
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

        if (!_childrenByDir.ContainsKey("\\"))
            _childrenByDir["\\"] = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
    }

    private void RebuildDirectoryIndexesLocked()
    {
        _childrenByDir.Clear();
        _dirListingCache.Clear();
        _liveBlobIds.Clear();

        foreach (var kv in _manifest.Entries)
        {
            VaultEntry e = kv.Value;
            if (e.IsDirectory)
            {
                if (!_childrenByDir.ContainsKey(e.VirtualPath))
                    _childrenByDir[e.VirtualPath] = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
            }
            else if (e.BlobId != Guid.Empty)
            {
                _liveBlobIds.Add(e.BlobId);
            }

            if (e.VirtualPath == "\\")
                continue;

            string parent = GetParentPath(e.VirtualPath);
            if (!_childrenByDir.TryGetValue(parent, out var siblings))
            {
                siblings = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
                _childrenByDir[parent] = siblings;
            }
            siblings[GetFileName(e.VirtualPath)] = e;
        }

        if (!_childrenByDir.ContainsKey("\\"))
            _childrenByDir["\\"] = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
    }

    private void AddManifestEntryLocked(VaultEntry entry)
    {
        _manifest.Entries[entry.VirtualPath] = entry;
        if (entry.IsDirectory)
        {
            if (!_childrenByDir.ContainsKey(entry.VirtualPath))
                _childrenByDir[entry.VirtualPath] = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
            _dirListingCache.Remove(entry.VirtualPath);
        }
        else if (entry.BlobId != Guid.Empty)
        {
            _liveBlobIds.Add(entry.BlobId);
        }

        if (entry.VirtualPath != "\\")
        {
            string parent = GetParentPath(entry.VirtualPath);
            if (!_childrenByDir.TryGetValue(parent, out var siblings))
            {
                siblings = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
                _childrenByDir[parent] = siblings;
            }
            siblings[GetFileName(entry.VirtualPath)] = entry;
            _dirListingCache.Remove(parent);
        }
    }

    private void RemoveManifestEntryLocked(string virtualPath)
    {
        if (!_manifest.Entries.Remove(virtualPath, out var removed))
            return;

        if (removed.IsDirectory)
        {
            _childrenByDir.Remove(virtualPath);
            _dirListingCache.Remove(virtualPath);
        }
        else if (removed.BlobId != Guid.Empty)
        {
            _liveBlobIds.Remove(removed.BlobId);
        }

        if (virtualPath != "\\")
        {
            string parent = GetParentPath(virtualPath);
            if (_childrenByDir.TryGetValue(parent, out var siblings))
                siblings.Remove(GetFileName(virtualPath));
            _dirListingCache.Remove(parent);
        }
    }

    private bool HasChildrenLocked(string dirPath)
        => _childrenByDir.TryGetValue(dirPath, out var children) && children.Count > 0;

    private List<(string OldPath, VaultEntry Entry)> CollectSubtreeEntriesLocked(string dirPath, VaultEntry rootEntry)
    {
        var result = new List<(string OldPath, VaultEntry Entry)> { (dirPath, rootEntry) };
        var stack = new Stack<string>();
        stack.Push(dirPath);
        while (stack.Count > 0)
        {
            string currentDir = stack.Pop();
            if (!_childrenByDir.TryGetValue(currentDir, out var children))
                continue;
            foreach (var child in children.Values)
            {
                result.Add((child.VirtualPath, child));
                if (child.IsDirectory)
                    stack.Push(child.VirtualPath);
            }
        }
        return result;
    }

    private List<(string Name, VaultEntry Entry)> GetSortedDirectoryListingLocked(string dirPath, VaultEntry dirEntry)
    {
        if (_dirListingCache.TryGetValue(dirPath, out var cached))
            return cached;

        _childrenByDir.TryGetValue(dirPath, out var children);
        int extra = dirPath != "\\" ? 2 : 0;
        var items = new List<(string Name, VaultEntry Entry)>((children?.Count ?? 0) + extra);
        if (dirPath != "\\")
        {
            items.Add((".", dirEntry));
            string parentPath = GetParentPath(dirPath);
            items.Add(("..", _manifest.Entries.GetValueOrDefault(parentPath, dirEntry)));
        }

        if (children != null)
        {
            foreach (var kv in children)
                items.Add((kv.Key, kv.Value));
        }

        items.Sort(DirEntryNameComparer.Instance);
        _dirListingCache[dirPath] = items;
        return items;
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
            ? ChunkedFileStore.CreateNew(path, blobId, _contentRootKey.Bytes, flushToDisk: !createNew)
            : ChunkedFileStore.OpenExisting(path, blobId, _contentRootKey.Bytes, expectedManifestLength: null);

        if (!created && entry != null && store.LogicalLength != entry.PlaintextSize)
        {
            LogInfo($"Open reconciliation: '{entry.VirtualPath}' index size ({entry.PlaintextSize}) differed from authenticated FVB2 header ({store.LogicalLength}); updating index.");
            entry.PlaintextSize = store.LogicalLength;
            RecordManifestUpsertLocked(entry);
            _manifestDirty = true;
            ArmGroupCommitTimerLocked();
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
            if (shouldDelete)
                handle.Store.SuppressFlushOnDispose = true;
            handle.Store.Dispose();
            _openBlobs.Remove(blobId);
            if (shouldDelete)
                DeleteBlobFilesInternal(blobId);
        }
    }

    private void DeleteBlobFilesInternal(Guid blobId)
    {
        _pendingWalCleanupBlobs.Remove(blobId);
        _pendingNewUnclosedBlobs.Remove(blobId);
        RemovePendingGcwalBlobLocked(blobId);
        _gcwalResidentBlobs.Remove(blobId);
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

    private VaultManifest BuildCommittedManifestSnapshot()
    {
        var snapshot = new VaultManifest
        {
            ManifestVersion = _manifest.ManifestVersion,
            Revision = _manifest.Revision,
            NextFileIndex = _manifest.NextFileIndex,
            GroupJournalEpoch = _manifest.GroupJournalEpoch,
            GroupJournalLastCheckpointedSeq = _manifest.GroupJournalLastCheckpointedSeq,
            GroupJournalNextSeq = _manifest.GroupJournalNextSeq,
            MetadataMacRequired = _manifest.MetadataMacRequired,
            MinMetadataFormatVersion = _manifest.MinMetadataFormatVersion
        };
        foreach (var kv in _manifest.Entries)
        {
            if (!kv.Value.IsDirectory && _pendingNewUnclosedBlobs.Contains(kv.Value.BlobId))
                continue;
            snapshot.Entries[kv.Key] = kv.Value;
        }
        return snapshot;
    }

    private void SaveManifestInternal()
    {
        try { _groupCommitTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { }
        _timerArmed = false;

        VaultManifest manifestToSave = _pendingNewUnclosedBlobs.Count == 0
            ? _manifest
            : BuildCommittedManifestSnapshot();
        VaultCrypto.SaveEncryptedManifest(_manifestPath, manifestToSave, _manifestKey.Bytes, _vaultId);
        _manifest.Revision = manifestToSave.Revision;
        _manifestDirty = false;
        CompletePendingWalCleanupBlobsLocked();
    }

    private void CompletePendingWalCleanupBlobsLocked()
    {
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
        long swStart = Stopwatch.GetTimestamp();
        try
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
        finally
        {
            RecordTiming(ref _getSecurityByNameTicks, ref _getSecurityByNameCalls, swStart);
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
        long swStart = Stopwatch.GetTimestamp();
        try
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
                {
                    AcquireBlob(entry.BlobId, createNew: true, entry: entry);
                    _pendingNewUnclosedBlobs.Add(entry.BlobId);
                }

                AddManifestEntryLocked(entry);
                parentEntry.LastWriteTimeUtcFileTime = now;
                RecordManifestUpsertLocked(parentEntry);
                if (isDir)
                {
                    RecordManifestUpsertLocked(entry);
                    _manifestDirty = true;
                    ArmGroupCommitTimerLocked();
                }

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
        finally
        {
            RecordTiming(ref _createTicks, ref _createCalls, swStart);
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
        long swStart = Stopwatch.GetTimestamp();
        try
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
        finally
        {
            RecordTiming(ref _openTicks, ref _openCalls, swStart);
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
        long swStart = Stopwatch.GetTimestamp();
        try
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

                if (_gcwalResidentBlobs.Contains(entry.BlobId))
                    CheckpointGcwalToDiskLocked();
                _pendingNewUnclosedBlobs.Remove(entry.BlobId);
                RemovePendingGcwalBlobLocked(entry.BlobId);

                OpenBlobHandle? handle = null;
                if (_openBlobs.TryGetValue(entry.BlobId, out handle))
                {
                    handle.Store.SuppressFlushOnDispose = false;
                    handle.Store.SetLength(0, deferWalCleanup: true);
                }

                long now = DateTime.UtcNow.ToFileTimeUtc();
                entry.PlaintextSize = 0;
                entry.FileAttributes = (ReplaceFileAttributes
                    ? (FileAttributes | FILE_ATTRIBUTE_ARCHIVE)
                    : (entry.FileAttributes | FileAttributes | FILE_ATTRIBUTE_ARCHIVE)) | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
                entry.LastWriteTimeUtcFileTime = now;
                entry.ChangeTimeUtcFileTime = now;
                ctx.Modified = true;
                RecordManifestUpsertLocked(entry);
                _manifestDirty = true;
                FlushGroupCommitLocked();
                handle?.Store.CompletePendingWalCleanup();

                FillFileInfo(entry, out FileInfo);
                return STATUS_SUCCESS;
            }
        }
        finally
        {
            RecordTiming(ref _overwriteTicks, ref _overwriteCalls, swStart);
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

            byte[] temp = ArrayPool<byte>.Shared.Rent((int)Length);
            try
            {
                int read = handle.Store.Read((long)Offset, temp.AsSpan(0, (int)Length));
                if (read <= 0) return STATUS_END_OF_FILE;
                Marshal.Copy(temp, 0, Buffer, read);
                BytesTransferred = (uint)read;
                return STATUS_SUCCESS;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(temp.AsSpan(0, (int)Length));
                ArrayPool<byte>.Shared.Return(temp);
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
        long swStart = Stopwatch.GetTimestamp();
        try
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

                bool isUnclosedNew = _pendingNewUnclosedBlobs.Contains(entry.BlobId);
                long projectedLen = Math.Max(handle.Store.LogicalLength, writeOffset + writeLen);
                bool inSmallGcwalScope = _pendingGcwalBlobs.ContainsKey(entry.BlobId) || _gcwalResidentBlobs.Contains(entry.BlobId);

                int writeLenInt = (int)writeLen;
                bool useDeferredWrite = isUnclosedNew || (inSmallGcwalScope && projectedLen <= GroupWalMaxBlobBytes);
                bool willExtend = (writeOffset + writeLen) > handle.Store.LogicalLength;
                byte[] temp = ArrayPool<byte>.Shared.Rent(writeLenInt);
                try
                {
                    Marshal.Copy(Buffer, temp, 0, writeLenInt);
                    ReadOnlySpan<byte> payloadSpan = temp.AsSpan(0, writeLenInt);
                    int written = useDeferredWrite
                        ? handle.Store.WriteDeferred(writeOffset, payloadSpan)
                        : handle.Store.Write(writeOffset, payloadSpan, deferWalCleanup: willExtend);
                    BytesTransferred = (uint)written;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(temp.AsSpan(0, writeLenInt));
                    ArrayPool<byte>.Shared.Return(temp);
                }

                if (!useDeferredWrite && willExtend)
                    _pendingWalCleanupBlobs.Add(entry.BlobId);

                long now = DateTime.UtcNow.ToFileTimeUtc();
                entry.PlaintextSize = handle.Store.LogicalLength;
                entry.LastWriteTimeUtcFileTime = now;
                entry.ChangeTimeUtcFileTime = now;
                ctx.Modified = true;
                if (!isUnclosedNew && !inSmallGcwalScope)
                {
                    RecordManifestUpsertLocked(entry);
                    _manifestDirty = true;
                    ArmGroupCommitTimerLocked();
                }

                FillFileInfo(entry, out FileInfo);
                return STATUS_SUCCESS;
            }
        }
        finally
        {
            RecordTiming(ref _writeTicks, ref _writeCalls, swStart);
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
                bool needCheckpoint = false;
                if (!ctx.IsDirectory && ctx.BlobId != Guid.Empty)
                {
                    needCheckpoint = _gcwalResidentBlobs.Contains(ctx.BlobId);
                    _pendingNewUnclosedBlobs.Remove(ctx.BlobId);
                    RemovePendingGcwalBlobLocked(ctx.BlobId);
                    if (_openBlobs.TryGetValue(ctx.BlobId, out var handle))
                    {
                        handle.Store.SuppressFlushOnDispose = false;
                        handle.Store.Flush();
                    }
                    _manifestDirty = true;
                }
                if (_manifest.Entries.TryGetValue(ctx.VirtualPath, out var entry))
                {
                    RecordManifestUpsertLocked(entry);
                    FillFileInfo(entry, out FileInfo);
                }
                if (needCheckpoint)
                    CheckpointGcwalToDiskLocked();
            }

            if (_manifestDirty || _pendingGcwalBlobs.Count > 0 || _pendingManifestDeletes.Count > 0 || _pendingManifestUpserts.Count > 0)
                FlushGroupCommitLocked();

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

            RecordManifestUpsertLocked(entry);
            _manifestDirty = true;
            ArmGroupCommitTimerLocked();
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
                if (_gcwalResidentBlobs.Contains(entry.BlobId))
                    CheckpointGcwalToDiskLocked();
                _pendingNewUnclosedBlobs.Remove(entry.BlobId);
                RemovePendingGcwalBlobLocked(entry.BlobId);
                handle.Store.SuppressFlushOnDispose = false;
                handle.Store.SetLength((long)NewSize, deferWalCleanup: true);
                entry.PlaintextSize = handle.Store.LogicalLength;
                entry.LastWriteTimeUtcFileTime = DateTime.UtcNow.ToFileTimeUtc();
                ctx.Modified = true;
                RecordManifestUpsertLocked(entry);
                _manifestDirty = true;
                FlushGroupCommitLocked();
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

            if (entry.IsDirectory && HasChildrenLocked(norm))
                return STATUS_DIRECTORY_NOT_EMPTY;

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

            if (newNorm.Equals(oldNorm, StringComparison.Ordinal) ||
                (entry.IsDirectory && newNorm.StartsWith(oldNorm + "\\", StringComparison.OrdinalIgnoreCase)))
            {
                return STATUS_INVALID_PARAMETER;
            }

            string newParent = GetParentPath(newNorm);
            if (!_manifest.Entries.TryGetValue(newParent, out var parentEntry) || !parentEntry.IsDirectory)
                return STATUS_OBJECT_PATH_NOT_FOUND;

            if (!oldNorm.Equals(newNorm, StringComparison.OrdinalIgnoreCase) &&
                _manifest.Entries.TryGetValue(newNorm, out var existingTarget))
            {
                if (!ReplaceIfExists) return STATUS_OBJECT_NAME_COLLISION;
                if (existingTarget.IsDirectory) return STATUS_ACCESS_DENIED;

                RemoveManifestEntryLocked(newNorm);
                RecordManifestDeleteLocked(newNorm);
                if (existingTarget.BlobId != Guid.Empty)
                {
                    _pendingNewUnclosedBlobs.Remove(existingTarget.BlobId);
                    RemovePendingGcwalBlobLocked(existingTarget.BlobId);
                    if (_openBlobs.TryGetValue(existingTarget.BlobId, out var openTarget))
                        openTarget.DeleteOnFinalRelease = true;
                    else
                        DeleteBlobFilesInternal(existingTarget.BlobId);
                }
            }

            string oldPrefix = oldNorm + "\\";
            if (entry.IsDirectory)
            {
                var toMove = CollectSubtreeEntriesLocked(oldNorm, entry);

                foreach (var item in toMove)
                {
                    RemoveManifestEntryLocked(item.OldPath);
                    RecordManifestDeleteLocked(item.OldPath);
                }
                foreach (var item in toMove)
                {
                    string updatedPath = item.OldPath.Equals(oldNorm, StringComparison.OrdinalIgnoreCase)
                        ? newNorm
                        : newNorm + item.OldPath[oldNorm.Length..];
                    item.Entry.VirtualPath = updatedPath;
                    AddManifestEntryLocked(item.Entry);
                    RecordManifestUpsertLocked(item.Entry);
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
                RemoveManifestEntryLocked(oldNorm);
                RecordManifestDeleteLocked(oldNorm);
                entry.VirtualPath = newNorm;
                AddManifestEntryLocked(entry);
                RecordManifestUpsertLocked(entry);

                foreach (var openCtx in _activeContexts)
                {
                    if (openCtx.VirtualPath.Equals(oldNorm, StringComparison.OrdinalIgnoreCase))
                        openCtx.VirtualPath = newNorm;
                }
            }

            _manifestDirty = true;
            FlushGroupCommitLocked();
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
        long swStart = Stopwatch.GetTimestamp();
        try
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
                        if (!entry.IsDirectory || !HasChildrenLocked(ctx.VirtualPath))
                        {
                            RemoveManifestEntryLocked(ctx.VirtualPath);
                            RecordManifestDeleteLocked(ctx.VirtualPath);
                            if (!entry.IsDirectory && ctx.BlobId != Guid.Empty)
                            {
                                Guid idToRelease = ctx.BlobId;
                                _pendingWalCleanupBlobs.Remove(idToRelease);
                                _pendingNewUnclosedBlobs.Remove(idToRelease);
                                RemovePendingGcwalBlobLocked(idToRelease);
                                try { ReleaseBlob(idToRelease, markForDelete: true); }
                                finally { ctx.BlobId = Guid.Empty; }
                            }
                            _manifestDirty = true;
                            FlushGroupCommitLocked();
                        }
                    }
                    return;
                }

                bool wasUnclosedNew = !ctx.IsDirectory && ctx.BlobId != Guid.Empty && _pendingNewUnclosedBlobs.Remove(ctx.BlobId);
                bool changed = ctx.Modified || wasUnclosedNew;

                if (_manifest.Entries.TryGetValue(ctx.VirtualPath, out var modEntry))
                {
                    long now = DateTime.UtcNow.ToFileTimeUtc();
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
                        RecordManifestUpsertLocked(modEntry);
                }

                if (!ctx.IsDirectory && ctx.BlobId != Guid.Empty && changed)
                {
                    _openBlobs.TryGetValue(ctx.BlobId, out var handle);
                    bool canStageInGcwal = handle != null &&
                        (wasUnclosedNew || _pendingGcwalBlobs.ContainsKey(ctx.BlobId) || _gcwalResidentBlobs.Contains(ctx.BlobId));

                    if (canStageInGcwal)
                    {
                        byte[]? rawFvb = handle!.Store.SnapshotRawBytesIfAtMost(GroupWalMaxBlobBytes);
                        if (rawFvb != null)
                        {
                            handle.Store.SuppressFlushOnDispose = true;
                            SetPendingGcwalBlobLocked(ctx.BlobId, rawFvb);
                            _manifestDirty = true;
                            if (_pendingGcwalBlobs.Count >= GroupCommitBatchMaxFiles || _pendingGcwalBytes >= GroupCommitBatchMaxBytes)
                                FlushGroupCommitLocked();
                            else
                                ArmGroupCommitTimerLocked();
                            return;
                        }

                        bool wasResident = _gcwalResidentBlobs.Contains(ctx.BlobId);
                        RemovePendingGcwalBlobLocked(ctx.BlobId);
                        handle.Store.SuppressFlushOnDispose = false;
                        handle.Store.Flush();
                        _manifestDirty = true;
                        if (wasResident)
                            CheckpointGcwalToDiskLocked();
                        else
                            FlushGroupCommitLocked();
                        return;
                    }

                    if (handle != null)
                        handle.Store.SuppressFlushOnDispose = false;
                    _manifestDirty = true;
                    ArmGroupCommitTimerLocked();
                    return;
                }

                if (changed)
                {
                    _manifestDirty = true;
                    ArmGroupCommitTimerLocked();
                }
            }
        }
        finally
        {
            RecordTiming(ref _cleanupTicks, ref _cleanupCalls, swStart);
        }
    }

    public override void Close(Object FileNode, Object FileDesc)
    {
        long swStart = Stopwatch.GetTimestamp();
        try
        {
            lock (_fsLock)
            {
                if (FileDesc is OpenFileContext ctx)
                {
                    _activeContexts.Remove(ctx);
                    if (!ctx.CleanedUp && !ctx.IsDirectory && ctx.BlobId != Guid.Empty && _pendingNewUnclosedBlobs.Remove(ctx.BlobId))
                    {
                        if (_manifest.Entries.TryGetValue(ctx.VirtualPath, out var unclosedEntry))
                            RecordManifestUpsertLocked(unclosedEntry);
                        _manifestDirty = true;
                        ArmGroupCommitTimerLocked();
                    }
                    if (!ctx.IsDirectory && ctx.BlobId != Guid.Empty)
                    {
                        Guid id = ctx.BlobId;
                        ctx.BlobId = Guid.Empty;
                        ReleaseBlob(id, markForDelete: false);
                    }
                }
            }
        }
        finally
        {
            RecordTiming(ref _closeTicks, ref _closeCalls, swStart);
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
        long swStart = Stopwatch.GetTimestamp();
        try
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
                    var items = GetSortedDirectoryListingLocked(ctx.VirtualPath, dirEntry);

                    int startIndex = 0;
                    if (!string.IsNullOrEmpty(Marker))
                    {
                        int found = items.BinarySearch((Marker, dirEntry), DirEntryNameComparer.Instance);
                        startIndex = found >= 0 ? found + 1 : ~found;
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
        finally
        {
            RecordTiming(ref _readDirectoryTicks, ref _readDirectoryCalls, swStart);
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
        try { FlushAllOpenFiles(); } catch { }

        lock (_fsLock)
        {
            if (_disposed) return;
            _disposed = true;
            try { _groupCommitTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan); }
            catch (ObjectDisposedException) { }
            _timerArmed = false;

            foreach (var handle in _openBlobs.Values)
            {
                try { handle.Store.Dispose(); } catch { }
            }
            _openBlobs.Clear();
            _activeContexts.Clear();

            foreach (var kv in _pendingGcwalBlobs)
                CryptographicOperations.ZeroMemory(kv.Value);
            _pendingGcwalBlobs.Clear();
            _pendingGcwalBytes = 0;

            _manifestKey.Dispose();
            _contentRootKey.Dispose();
        }
        using (var timerWait = new ManualResetEvent(false))
        {
            try
            {
                if (_groupCommitTimer.Dispose(timerWait))
                    timerWait.WaitOne(TimeSpan.FromSeconds(2));
            }
            catch (ObjectDisposedException) { }
        }
    }
}

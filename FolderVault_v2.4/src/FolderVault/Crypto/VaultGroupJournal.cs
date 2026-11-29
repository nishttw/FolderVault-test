using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using FolderVault.Models;

namespace FolderVault.Crypto;

public sealed record RejectedGroupBatch(string FileName, string Reason);

public sealed class GroupJournalReplayResult
{
    public int AppliedBlobCount { get; init; }
    public int AppliedBatchCount { get; init; }
    public long HighestAppliedSeq { get; init; }
    public List<string> AppliedWalPaths { get; } = new();
    public List<RejectedGroupBatch> Rejected { get; } = new();
}

/// <summary>
/// Authenticated O(batch_size) group write-ahead and manifest-delta journal (FVGW).
/// Every batch file is encrypted + authenticated with AES-256-GCM bound to (vaultId, epoch, seq)
/// via both AAD and internal header, must match the sequence number parsed from its filename,
/// and must form a strictly contiguous sequence above manifest.GroupJournalLastCheckpointedSeq.
/// Carrying manifest deltas alongside small blobs eliminates O(N^2) full-manifest rewrites
/// during small-file bursts while preserving sub-second crash durability.
/// </summary>
public static class VaultGroupJournal
{
    private static readonly byte[] PayloadMagic = Encoding.ASCII.GetBytes("FVGW");
    private const byte PayloadVersionV2 = 2;
    private const byte PayloadVersionV3 = 3;
    private const int MaxBatchPlaintextBytes = 32 * 1024 * 1024;
    private const int MaxEntryBlobBytes = 2 * 1024 * 1024;
    private static readonly Regex BatchNameRegex = new(@"^batch_(\d+)\.wal$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private sealed record DecodedBatch(
        ulong NextFileIndex,
        List<string> Deletes,
        List<VaultEntry> Upserts,
        List<(Guid BlobId, byte[] Data)> Blobs);

    public static string GetJournalDirectory(string vaultStoreDir) => Path.Combine(vaultStoreDir, "gcwal");
    public static string GetRejectedDirectory(string vaultStoreDir) => Path.Combine(vaultStoreDir, "gcwal_rejected");

    public static string EnsureEpochInitialized(VaultManifest manifest)
    {
        if (string.IsNullOrWhiteSpace(manifest.GroupJournalEpoch))
            manifest.GroupJournalEpoch = Guid.NewGuid().ToString("N");
        if (manifest.GroupJournalLastCheckpointedSeq < 0)
            manifest.GroupJournalLastCheckpointedSeq = 0;
        if (manifest.GroupJournalNextSeq <= manifest.GroupJournalLastCheckpointedSeq)
            manifest.GroupJournalNextSeq = manifest.GroupJournalLastCheckpointedSeq + 1;
        return manifest.GroupJournalEpoch;
    }

    public static long WriteBatch(
        string vaultStoreDir,
        string epoch,
        long sequenceNumber,
        IReadOnlyDictionary<Guid, byte[]> blobs,
        byte[] manifestKey,
        string vaultId,
        IReadOnlyCollection<string>? manifestDeletes = null,
        IReadOnlyCollection<VaultEntry>? manifestUpserts = null,
        ulong nextFileIndex = 0)
    {
        int deleteCount = manifestDeletes?.Count ?? 0;
        int upsertCount = manifestUpserts?.Count ?? 0;
        if (blobs.Count == 0 && deleteCount == 0 && upsertCount == 0)
            return 0;
        if (string.IsNullOrWhiteSpace(epoch))
            throw new ArgumentException("Group journal epoch cannot be empty.", nameof(epoch));
        if (sequenceNumber <= 0)
            throw new ArgumentOutOfRangeException(nameof(sequenceNumber), "Sequence number must be positive.");

        string dir = GetJournalDirectory(vaultStoreDir);
        Directory.CreateDirectory(dir);

        byte[] epochBytes = Encoding.UTF8.GetBytes(epoch);
        if (epochBytes.Length > 256)
            throw new ArgumentException("Epoch too long.", nameof(epoch));

        var encodedDeletes = new List<byte[]>(deleteCount);
        var encodedUpserts = new List<(byte[] PathBytes, VaultEntry Entry)>(upsertCount);

        int plainLen = 4 + 1 + 2 + epochBytes.Length + 8 + 8 + 4 + 4 + 4;
        if (manifestDeletes != null)
        {
            foreach (string delPath in manifestDeletes)
            {
                byte[] pb = Encoding.UTF8.GetBytes(delPath);
                if (pb.Length > ushort.MaxValue)
                    throw new InvalidOperationException("Deleted path exceeds max delta encoding length.");
                encodedDeletes.Add(pb);
                plainLen += 2 + pb.Length;
            }
        }

        if (manifestUpserts != null)
        {
            foreach (var entry in manifestUpserts)
            {
                byte[] pb = Encoding.UTF8.GetBytes(entry.VirtualPath);
                if (pb.Length > ushort.MaxValue)
                    throw new InvalidOperationException("Entry path exceeds max delta encoding length.");
                encodedUpserts.Add((pb, entry));
                plainLen += 2 + pb.Length + 1 + 16 + 8 + 8 + 4 + 32;
            }
        }

        foreach (var kv in blobs)
        {
            if (kv.Value.Length > MaxEntryBlobBytes)
                throw new InvalidOperationException($"Blob {kv.Key:N} ({kv.Value.Length} B) exceeds group journal limit.");
            plainLen += 16 + 4 + kv.Value.Length;
        }
        if (plainLen > MaxBatchPlaintextBytes)
            throw new InvalidOperationException($"Group journal batch ({plainLen} B) exceeds maximum size.");

        byte[] plaintext = new byte[plainLen];
        byte[] ciphertext = new byte[plainLen];
        byte[] nonce = RandomNumberGenerator.GetBytes(VaultCrypto.NonceSizeBytes);
        byte[] tag = new byte[VaultCrypto.TagSizeBytes];
        byte[] aad = BuildAad(vaultId, epoch, sequenceNumber);

        string tmpPath = Path.Combine(dir, $"batch_{sequenceNumber:D8}.wal.tmp");
        string finalPath = Path.Combine(dir, $"batch_{sequenceNumber:D8}.wal");

        try
        {
            int pos = 0;
            PayloadMagic.CopyTo(plaintext.AsSpan(pos, 4));
            pos += 4;
            plaintext[pos++] = PayloadVersionV3;
            BinaryPrimitives.WriteUInt16LittleEndian(plaintext.AsSpan(pos, 2), (ushort)epochBytes.Length);
            pos += 2;
            epochBytes.CopyTo(plaintext.AsSpan(pos, epochBytes.Length));
            pos += epochBytes.Length;
            BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(pos, 8), sequenceNumber);
            pos += 8;
            BinaryPrimitives.WriteUInt64LittleEndian(plaintext.AsSpan(pos, 8), nextFileIndex);
            pos += 8;

            BinaryPrimitives.WriteInt32LittleEndian(plaintext.AsSpan(pos, 4), encodedDeletes.Count);
            pos += 4;
            foreach (byte[] pb in encodedDeletes)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(plaintext.AsSpan(pos, 2), (ushort)pb.Length);
                pos += 2;
                pb.CopyTo(plaintext.AsSpan(pos, pb.Length));
                pos += pb.Length;
            }

            BinaryPrimitives.WriteInt32LittleEndian(plaintext.AsSpan(pos, 4), encodedUpserts.Count);
            pos += 4;
            foreach (var (pb, entry) in encodedUpserts)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(plaintext.AsSpan(pos, 2), (ushort)pb.Length);
                pos += 2;
                pb.CopyTo(plaintext.AsSpan(pos, pb.Length));
                pos += pb.Length;
                plaintext[pos++] = entry.IsDirectory ? (byte)1 : (byte)0;
                entry.BlobId.TryWriteBytes(plaintext.AsSpan(pos, 16));
                pos += 16;
                BinaryPrimitives.WriteUInt64LittleEndian(plaintext.AsSpan(pos, 8), entry.FileIndex);
                pos += 8;
                BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(pos, 8), entry.PlaintextSize);
                pos += 8;
                BinaryPrimitives.WriteUInt32LittleEndian(plaintext.AsSpan(pos, 4), entry.FileAttributes);
                pos += 4;
                BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(pos, 8), entry.CreationTimeUtcFileTime);
                pos += 8;
                BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(pos, 8), entry.LastAccessTimeUtcFileTime);
                pos += 8;
                BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(pos, 8), entry.LastWriteTimeUtcFileTime);
                pos += 8;
                BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(pos, 8), entry.ChangeTimeUtcFileTime);
                pos += 8;
            }

            BinaryPrimitives.WriteInt32LittleEndian(plaintext.AsSpan(pos, 4), blobs.Count);
            pos += 4;
            foreach (var kv in blobs)
            {
                kv.Key.TryWriteBytes(plaintext.AsSpan(pos, 16));
                pos += 16;
                BinaryPrimitives.WriteInt32LittleEndian(plaintext.AsSpan(pos, 4), kv.Value.Length);
                pos += 4;
                kv.Value.CopyTo(plaintext.AsSpan(pos));
                pos += kv.Value.Length;
            }

            using (var aes = new AesGcm(manifestKey, VaultCrypto.TagSizeBytes))
                aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

            using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                fs.Write(nonce);
                fs.Write(tag);
                fs.Write(ciphertext);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tmpPath, finalPath, overwrite: true);
            return VaultCrypto.NonceSizeBytes + VaultCrypto.TagSizeBytes + plainLen;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(ciphertext);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(tag);
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
        }
    }

    /// <summary>
    /// Validates and replays pending group batches (manifest deltas + small-file blobs) cleanly.
    /// Rejects (quarantines and reports, never applies) any batch that:
    /// - does not match batch_&lt;seq&gt;.wal with a unique positive integer seq,
    /// - has seq &lt;= manifest.GroupJournalLastCheckpointedSeq (stale/rollback batch),
    /// - is non-contiguous above manifest.GroupJournalLastCheckpointedSeq,
    /// - fails AES-256-GCM authentication with (vaultId, manifest.GroupJournalEpoch, seq) AAD, or
    /// - carries a mismatched internal epoch or sequence header.
    /// Does NOT delete applied batches until caller commits updated manifest.enc checkpoint.
    /// </summary>
    public static GroupJournalReplayResult ReplayPendingIfAny(
        string vaultStoreDir,
        VaultManifest manifest,
        byte[] manifestKey,
        string vaultId,
        Action<string>? log = null)
    {
        var result = new GroupJournalReplayResult { HighestAppliedSeq = manifest.GroupJournalLastCheckpointedSeq };
        string dir = GetJournalDirectory(vaultStoreDir);
        if (!Directory.Exists(dir))
            return result;

        foreach (string tmp in Directory.EnumerateFiles(dir, "*.wal.tmp"))
        {
            try { File.Delete(tmp); } catch { }
        }

        string[] allFiles = Directory.GetFiles(dir);
        if (allFiles.Length == 0)
        {
            TryDeleteEmptyDirectory(dir);
            return result;
        }

        var candidates = new List<(long Seq, string Path, string Name)>();
        var seenSeqs = new HashSet<long>();
        foreach (string filePath in allFiles.OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            string name = Path.GetFileName(filePath);
            var m = BatchNameRegex.Match(name);
            if (!m.Success || !long.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out long seq) || seq <= 0)
            {
                RejectAndQuarantineFile(vaultStoreDir, filePath, $"Unexpected file name '{name}' in group journal.", result, log);
                continue;
            }
            if (!seenSeqs.Add(seq))
            {
                RejectAndQuarantineFile(vaultStoreDir, filePath, $"Duplicate batch sequence number {seq} ('{name}').", result, log);
                continue;
            }
            candidates.Add((seq, filePath, name));
        }

        candidates.Sort((a, b) => a.Seq.CompareTo(b.Seq));

        long expectedSeq = manifest.GroupJournalLastCheckpointedSeq + 1;
        long highestAppliedSeq = manifest.GroupJournalLastCheckpointedSeq;
        int appliedBatchCount = 0;
        bool sequenceBroken = false;
        var stagedBlobs = new Dictionary<Guid, byte[]>();
        string expectedEpoch = manifest.GroupJournalEpoch;

        foreach (var item in candidates)
        {
            if (item.Seq <= manifest.GroupJournalLastCheckpointedSeq)
            {
                RejectAndQuarantineFile(
                    vaultStoreDir,
                    item.Path,
                    $"Rejected stale/rolled-back group batch '{item.Name}' (seq {item.Seq} <= checkpointed {manifest.GroupJournalLastCheckpointedSeq}).",
                    result,
                    log);
                continue;
            }

            if (string.IsNullOrWhiteSpace(expectedEpoch))
            {
                RejectAndQuarantineFile(
                    vaultStoreDir,
                    item.Path,
                    $"Rejected group batch '{item.Name}': vault manifest has no group journal epoch.",
                    result,
                    log);
                sequenceBroken = true;
                continue;
            }

            if (sequenceBroken || item.Seq != expectedSeq)
            {
                RejectAndQuarantineFile(
                    vaultStoreDir,
                    item.Path,
                    $"Rejected out-of-sequence group batch '{item.Name}' (seq {item.Seq}, expected contiguous {expectedSeq}).",
                    result,
                    log);
                sequenceBroken = true;
                continue;
            }

            try
            {
                DecodedBatch batch = ReadAndAuthenticateBatch(
                    item.Path, expectedEpoch, item.Seq, manifestKey, vaultId);

                foreach (string delPath in batch.Deletes)
                    manifest.Entries.Remove(delPath);

                foreach (VaultEntry entry in batch.Upserts)
                    manifest.Entries[entry.VirtualPath] = entry;

                if (batch.NextFileIndex > manifest.NextFileIndex)
                    manifest.NextFileIndex = batch.NextFileIndex;

                foreach (var (blobId, fvbData) in batch.Blobs)
                {
                    if (stagedBlobs.TryGetValue(blobId, out byte[]? oldData))
                        CryptographicOperations.ZeroMemory(oldData);
                    stagedBlobs[blobId] = fvbData;
                }

                result.AppliedWalPaths.Add(item.Path);
                appliedBatchCount++;
                highestAppliedSeq = item.Seq;
                expectedSeq = item.Seq + 1;
            }
            catch (Exception ex)
            {
                RejectAndQuarantineFile(
                    vaultStoreDir,
                    item.Path,
                    $"Rejected tampered or invalid group batch '{item.Name}': {ex.Message}",
                    result,
                    log);
                sequenceBroken = true;
            }
        }

        // Only materialize blobs still referenced after applying all verified manifest deltas.
        var activeBlobIds = manifest.Entries.Values
            .Where(e => !e.IsDirectory && e.BlobId != Guid.Empty)
            .Select(e => e.BlobId)
            .ToHashSet();

        int materializedCount = 0;
        string blobsDir = Path.Combine(vaultStoreDir, "blobs");
        if (stagedBlobs.Count > 0)
            Directory.CreateDirectory(blobsDir);

        foreach (var kv in stagedBlobs)
        {
            if (!activeBlobIds.Contains(kv.Key))
            {
                CryptographicOperations.ZeroMemory(kv.Value);
                continue;
            }

            string finalBlobPath = Path.Combine(blobsDir, kv.Key.ToString("N") + ".fvb");
            string tmpBlobPath = finalBlobPath + ".gctmp";
            string stalePerBlobWal = finalBlobPath + ".wal";
            try
            {
                using (var fs = new FileStream(tmpBlobPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                {
                    fs.Write(kv.Value);
                    fs.Flush(flushToDisk: true);
                }

                try { if (File.Exists(stalePerBlobWal)) File.Delete(stalePerBlobWal); } catch { }
                File.Move(tmpBlobPath, finalBlobPath, overwrite: true);
                materializedCount++;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kv.Value);
                try { if (File.Exists(tmpBlobPath)) File.Delete(tmpBlobPath); } catch { }
            }
        }

        if (appliedBatchCount > 0)
            log?.Invoke($"Replayed {appliedBatchCount} verified group journal batch(es) ({materializedCount} file(s), up to seq {highestAppliedSeq}).");

        if (highestAppliedSeq > manifest.GroupJournalLastCheckpointedSeq)
            manifest.GroupJournalLastCheckpointedSeq = highestAppliedSeq;
        if (manifest.GroupJournalNextSeq <= manifest.GroupJournalLastCheckpointedSeq)
            manifest.GroupJournalNextSeq = manifest.GroupJournalLastCheckpointedSeq + 1;

        var finalResult = new GroupJournalReplayResult
        {
            AppliedBlobCount = materializedCount,
            AppliedBatchCount = appliedBatchCount,
            HighestAppliedSeq = highestAppliedSeq
        };
        finalResult.AppliedWalPaths.AddRange(result.AppliedWalPaths);
        finalResult.Rejected.AddRange(result.Rejected);
        return finalResult;
    }

    public static void DeleteAppliedBatchFiles(string vaultStoreDir, IEnumerable<string>? specificPaths = null)
    {
        string dir = GetJournalDirectory(vaultStoreDir);
        if (!Directory.Exists(dir))
            return;

        IEnumerable<string> files = specificPaths ?? Directory.EnumerateFiles(dir);
        foreach (string f in files)
        {
            try { if (File.Exists(f)) File.Delete(f); } catch { }
        }
        TryDeleteEmptyDirectory(dir);
    }

    private static DecodedBatch ReadAndAuthenticateBatch(
        string walFile,
        string expectedEpoch,
        long expectedSeq,
        byte[] manifestKey,
        string vaultId)
    {
        byte[] raw = File.ReadAllBytes(walFile);
        int minHeader = VaultCrypto.NonceSizeBytes + VaultCrypto.TagSizeBytes + 4 + 1 + 2 + 8 + 4;
        if (raw.Length < minHeader)
            throw new CryptographicException($"Truncated group journal '{Path.GetFileName(walFile)}'.");

        var nonce = raw.AsSpan(0, VaultCrypto.NonceSizeBytes);
        var tag = raw.AsSpan(VaultCrypto.NonceSizeBytes, VaultCrypto.TagSizeBytes);
        var ciphertext = raw.AsSpan(VaultCrypto.NonceSizeBytes + VaultCrypto.TagSizeBytes);
        byte[] plaintext = new byte[ciphertext.Length];
        byte[] aad = BuildAad(vaultId, expectedEpoch, expectedSeq);

        try
        {
            using (var aes = new AesGcm(manifestKey, VaultCrypto.TagSizeBytes))
                aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

            if (plaintext.Length < 19 || !plaintext.AsSpan(0, 4).SequenceEqual(PayloadMagic))
                throw new InvalidDataException($"Invalid group journal header in '{Path.GetFileName(walFile)}'.");

            byte version = plaintext[4];
            if (version != PayloadVersionV2 && version != PayloadVersionV3)
                throw new InvalidDataException($"Unsupported group journal version {version} in '{Path.GetFileName(walFile)}'.");

            int pos = 5;
            ushort epochLen = BinaryPrimitives.ReadUInt16LittleEndian(plaintext.AsSpan(pos, 2));
            pos += 2;
            if (epochLen == 0 || pos + epochLen + 12 > plaintext.Length)
                throw new InvalidDataException($"Invalid epoch length in '{Path.GetFileName(walFile)}'.");

            string batchEpoch = Encoding.UTF8.GetString(plaintext.AsSpan(pos, epochLen));
            pos += epochLen;
            if (!string.Equals(batchEpoch, expectedEpoch, StringComparison.Ordinal))
                throw new CryptographicException($"Epoch mismatch in '{Path.GetFileName(walFile)}'.");

            long batchSeq = BinaryPrimitives.ReadInt64LittleEndian(plaintext.AsSpan(pos, 8));
            pos += 8;
            if (batchSeq != expectedSeq)
                throw new CryptographicException($"Sequence mismatch in '{Path.GetFileName(walFile)}' (header {batchSeq}, filename {expectedSeq}).");

            ulong nextFileIndex = 0;
            var deletes = new List<string>();
            var upserts = new List<VaultEntry>();

            if (version == PayloadVersionV3)
            {
                if (pos + 16 > plaintext.Length)
                    throw new InvalidDataException($"Truncated v3 header in '{Path.GetFileName(walFile)}'.");
                nextFileIndex = BinaryPrimitives.ReadUInt64LittleEndian(plaintext.AsSpan(pos, 8));
                pos += 8;

                int delCount = BinaryPrimitives.ReadInt32LittleEndian(plaintext.AsSpan(pos, 4));
                pos += 4;
                if (delCount < 0)
                    throw new InvalidDataException($"Negative delete count in '{Path.GetFileName(walFile)}'.");
                for (int i = 0; i < delCount; i++)
                {
                    if (pos + 2 > plaintext.Length)
                        throw new InvalidDataException($"Truncated delete path in '{Path.GetFileName(walFile)}'.");
                    ushort pLen = BinaryPrimitives.ReadUInt16LittleEndian(plaintext.AsSpan(pos, 2));
                    pos += 2;
                    if (pLen == 0 || pos + pLen > plaintext.Length)
                        throw new InvalidDataException($"Invalid delete path length in '{Path.GetFileName(walFile)}'.");
                    deletes.Add(Encoding.UTF8.GetString(plaintext.AsSpan(pos, pLen)));
                    pos += pLen;
                }

                if (pos + 4 > plaintext.Length)
                    throw new InvalidDataException($"Truncated upsert count in '{Path.GetFileName(walFile)}'.");
                int upsertCount = BinaryPrimitives.ReadInt32LittleEndian(plaintext.AsSpan(pos, 4));
                pos += 4;
                if (upsertCount < 0)
                    throw new InvalidDataException($"Negative upsert count in '{Path.GetFileName(walFile)}'.");
                for (int i = 0; i < upsertCount; i++)
                {
                    if (pos + 2 > plaintext.Length)
                        throw new InvalidDataException($"Truncated entry path in '{Path.GetFileName(walFile)}'.");
                    ushort pLen = BinaryPrimitives.ReadUInt16LittleEndian(plaintext.AsSpan(pos, 2));
                    pos += 2;
                    if (pLen == 0 || pos + pLen + 1 + 16 + 8 + 8 + 4 + 32 > plaintext.Length)
                        throw new InvalidDataException($"Truncated upsert entry in '{Path.GetFileName(walFile)}'.");

                    string vPath = Encoding.UTF8.GetString(plaintext.AsSpan(pos, pLen));
                    pos += pLen;
                    bool isDir = plaintext[pos++] != 0;
                    Guid blobId = new Guid(plaintext.AsSpan(pos, 16));
                    pos += 16;
                    ulong fileIdx = BinaryPrimitives.ReadUInt64LittleEndian(plaintext.AsSpan(pos, 8));
                    pos += 8;
                    long plainSize = BinaryPrimitives.ReadInt64LittleEndian(plaintext.AsSpan(pos, 8));
                    pos += 8;
                    uint fileAttrs = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(pos, 4));
                    pos += 4;
                    long ct = BinaryPrimitives.ReadInt64LittleEndian(plaintext.AsSpan(pos, 8));
                    pos += 8;
                    long at = BinaryPrimitives.ReadInt64LittleEndian(plaintext.AsSpan(pos, 8));
                    pos += 8;
                    long wt = BinaryPrimitives.ReadInt64LittleEndian(plaintext.AsSpan(pos, 8));
                    pos += 8;
                    long cht = BinaryPrimitives.ReadInt64LittleEndian(plaintext.AsSpan(pos, 8));
                    pos += 8;

                    upserts.Add(new VaultEntry
                    {
                        VirtualPath = vPath,
                        IsDirectory = isDir,
                        BlobId = blobId,
                        FileIndex = fileIdx,
                        PlaintextSize = plainSize,
                        FileAttributes = fileAttrs,
                        CreationTimeUtcFileTime = ct,
                        LastAccessTimeUtcFileTime = at,
                        LastWriteTimeUtcFileTime = wt,
                        ChangeTimeUtcFileTime = cht
                    });
                }
            }

            if (pos + 4 > plaintext.Length)
                throw new InvalidDataException($"Truncated blob count in '{Path.GetFileName(walFile)}'.");
            int blobCount = BinaryPrimitives.ReadInt32LittleEndian(plaintext.AsSpan(pos, 4));
            pos += 4;
            if (blobCount < 0)
                throw new InvalidDataException($"Negative blob count in '{Path.GetFileName(walFile)}'.");

            var blobs = new List<(Guid, byte[])>(blobCount);
            for (int i = 0; i < blobCount; i++)
            {
                if (pos + 20 > plaintext.Length)
                    throw new InvalidDataException($"Truncated blob metadata in '{Path.GetFileName(walFile)}'.");

                Guid blobId = new Guid(plaintext.AsSpan(pos, 16));
                pos += 16;
                int fvbLen = BinaryPrimitives.ReadInt32LittleEndian(plaintext.AsSpan(pos, 4));
                pos += 4;
                if (fvbLen < 0 || fvbLen > MaxEntryBlobBytes || pos + fvbLen > plaintext.Length)
                    throw new InvalidDataException($"Invalid blob payload length in '{Path.GetFileName(walFile)}'.");

                blobs.Add((blobId, plaintext.AsSpan(pos, fvbLen).ToArray()));
                pos += fvbLen;
            }

            if (pos != plaintext.Length)
                throw new InvalidDataException($"Trailing garbage in '{Path.GetFileName(walFile)}'.");

            return new DecodedBatch(nextFileIndex, deletes, upserts, blobs);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void RejectAndQuarantineFile(
        string vaultStoreDir,
        string walPath,
        string reason,
        GroupJournalReplayResult result,
        Action<string>? log)
    {
        string fileName = Path.GetFileName(walPath);
        result.Rejected.Add(new RejectedGroupBatch(fileName, reason));
        log?.Invoke(reason);

        try
        {
            string rejectedDir = GetRejectedDirectory(vaultStoreDir);
            Directory.CreateDirectory(rejectedDir);
            string dest = Path.Combine(rejectedDir, $"{fileName}.rejected-{DateTime.UtcNow:yyyyMMddHHmmssfff}");
            if (File.Exists(dest))
                dest = Path.Combine(rejectedDir, $"{fileName}.rejected-{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid():N}");
            if (File.Exists(walPath))
                File.Move(walPath, dest, overwrite: false);
        }
        catch { }
    }

    private static void TryDeleteEmptyDirectory(string dir)
    {
        try { Directory.Delete(dir, recursive: false); } catch { }
    }

    private static byte[] BuildAad(string vaultId, string epoch, long sequenceNumber) =>
        Encoding.UTF8.GetBytes($"FolderVault:v2:GCWAL:{vaultId}:{epoch}:{sequenceNumber}");
}

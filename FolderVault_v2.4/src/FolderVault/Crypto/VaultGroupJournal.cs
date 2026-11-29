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
    public long HighestAppliedSeq { get; init; }
    public List<string> AppliedWalPaths { get; } = new();
    public List<RejectedGroupBatch> Rejected { get; } = new();
}

/// <summary>
/// Authenticated batch write-ahead journal (FVGW) for small files during unlocked sessions.
/// Every batch file is bound via AES-256-GCM AAD and internal header to (vaultId, epoch, seq),
/// must match the sequence number parsed from its filename, and must be strictly contiguous
/// above manifest.GroupJournalLastCheckpointedSeq to block replay/rollback attacks.
/// </summary>
public static class VaultGroupJournal
{
    private static readonly byte[] PayloadMagic = Encoding.ASCII.GetBytes("FVGW");
    private const byte PayloadVersion = 2;
    private const int MaxBatchPlaintextBytes = 32 * 1024 * 1024;
    private const int MaxEntryBlobBytes = 2 * 1024 * 1024;
    private static readonly Regex BatchNameRegex = new(@"^batch_(\d+)\.wal$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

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

    public static void WriteBatch(
        string vaultStoreDir,
        string epoch,
        long sequenceNumber,
        IReadOnlyDictionary<Guid, byte[]> blobs,
        byte[] manifestKey,
        string vaultId)
    {
        if (blobs.Count == 0)
            return;
        if (string.IsNullOrWhiteSpace(epoch))
            throw new ArgumentException("Group journal epoch cannot be empty.", nameof(epoch));
        if (sequenceNumber <= 0)
            throw new ArgumentOutOfRangeException(nameof(sequenceNumber), "Sequence number must be positive.");

        string dir = GetJournalDirectory(vaultStoreDir);
        Directory.CreateDirectory(dir);

        byte[] epochBytes = Encoding.UTF8.GetBytes(epoch);
        if (epochBytes.Length > 256)
            throw new ArgumentException("Epoch too long.", nameof(epoch));

        int plainLen = 4 + 1 + 2 + epochBytes.Length + 8 + 4;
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
            plaintext[pos++] = PayloadVersion;
            BinaryPrimitives.WriteUInt16LittleEndian(plaintext.AsSpan(pos, 2), (ushort)epochBytes.Length);
            pos += 2;
            epochBytes.CopyTo(plaintext.AsSpan(pos, epochBytes.Length));
            pos += epochBytes.Length;
            BinaryPrimitives.WriteInt64LittleEndian(plaintext.AsSpan(pos, 8), sequenceNumber);
            pos += 8;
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
    /// Validates and replays pending group batches onto individual .fvb blobs.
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

        // Remove unfinalized temp batches; they never completed Flush(true) and never reached manifest.enc.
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

        var activeBlobIds = manifest.Entries.Values
            .Where(e => !e.IsDirectory && e.BlobId != Guid.Empty)
            .Select(e => e.BlobId)
            .ToHashSet();

        long expectedSeq = manifest.GroupJournalLastCheckpointedSeq + 1;
        long highestAppliedSeq = manifest.GroupJournalLastCheckpointedSeq;
        bool sequenceBroken = false;
        var latestBlobs = new Dictionary<Guid, byte[]>();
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
                List<(Guid BlobId, byte[] Data)> entries = ReadAndAuthenticateBatch(
                    item.Path, expectedEpoch, item.Seq, manifestKey, vaultId);

                foreach (var (blobId, fvbData) in entries)
                {
                    if (activeBlobIds.Contains(blobId))
                        latestBlobs[blobId] = fvbData;
                    else
                        CryptographicOperations.ZeroMemory(fvbData);
                }

                result.AppliedWalPaths.Add(item.Path);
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

        if (latestBlobs.Count > 0)
        {
            string blobsDir = Path.Combine(vaultStoreDir, "blobs");
            Directory.CreateDirectory(blobsDir);

            foreach (var kv in latestBlobs)
            {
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
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(kv.Value);
                    try { if (File.Exists(tmpBlobPath)) File.Delete(tmpBlobPath); } catch { }
                }
            }

            log?.Invoke($"Replayed {latestBlobs.Count} committed file(s) from verified group journal batches (up to seq {highestAppliedSeq}).");
        }

        if (highestAppliedSeq > manifest.GroupJournalLastCheckpointedSeq)
            manifest.GroupJournalLastCheckpointedSeq = highestAppliedSeq;
        if (manifest.GroupJournalNextSeq <= manifest.GroupJournalLastCheckpointedSeq)
            manifest.GroupJournalNextSeq = manifest.GroupJournalLastCheckpointedSeq + 1;

        return new GroupJournalReplayResult
        {
            AppliedBlobCount = latestBlobs.Count,
            HighestAppliedSeq = highestAppliedSeq
        }.WithPathsFrom(result);
    }

    private static GroupJournalReplayResult WithPathsFrom(this GroupJournalReplayResult target, GroupJournalReplayResult source)
    {
        target.AppliedWalPaths.AddRange(source.AppliedWalPaths);
        target.Rejected.AddRange(source.Rejected);
        return target;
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

    private static List<(Guid BlobId, byte[] Data)> ReadAndAuthenticateBatch(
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

            if (plaintext.Length < 19 ||
                !plaintext.AsSpan(0, 4).SequenceEqual(PayloadMagic) ||
                plaintext[4] != PayloadVersion)
            {
                throw new InvalidDataException($"Invalid group journal header in '{Path.GetFileName(walFile)}'.");
            }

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

            int entryCount = BinaryPrimitives.ReadInt32LittleEndian(plaintext.AsSpan(pos, 4));
            pos += 4;
            if (entryCount < 0)
                throw new InvalidDataException($"Negative entry count in '{Path.GetFileName(walFile)}'.");

            var entries = new List<(Guid, byte[])>(entryCount);
            for (int i = 0; i < entryCount; i++)
            {
                if (pos + 20 > plaintext.Length)
                    throw new InvalidDataException($"Truncated entry metadata in '{Path.GetFileName(walFile)}'.");

                Guid blobId = new Guid(plaintext.AsSpan(pos, 16));
                pos += 16;
                int fvbLen = BinaryPrimitives.ReadInt32LittleEndian(plaintext.AsSpan(pos, 4));
                pos += 4;
                if (fvbLen < 0 || fvbLen > MaxEntryBlobBytes || pos + fvbLen > plaintext.Length)
                    throw new InvalidDataException($"Invalid blob payload length in '{Path.GetFileName(walFile)}'.");

                entries.Add((blobId, plaintext.AsSpan(pos, fvbLen).ToArray()));
                pos += fvbLen;
            }

            if (pos != plaintext.Length)
                throw new InvalidDataException($"Trailing garbage in '{Path.GetFileName(walFile)}'.");

            return entries;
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

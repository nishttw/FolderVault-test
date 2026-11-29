using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using FolderVault.Models;

namespace FolderVault.Crypto;

/// <summary>
/// Authenticated batch write-ahead journal (FVGW) for small files during unlocked sessions.
/// Serializes committed small-file FVB2 images into one sequential AES-256-GCM journal file
/// flushed once per group-commit batch before manifest.enc is updated, avoiding per-file
/// FlushFileBuffers barriers while preserving sub-second crash durability.
/// </summary>
public static class VaultGroupJournal
{
    private static readonly byte[] PayloadMagic = Encoding.ASCII.GetBytes("FVGW");
    private const byte PayloadVersion = 1;
    private const int MaxBatchPlaintextBytes = 32 * 1024 * 1024;
    private const int MaxEntryBlobBytes = 2 * 1024 * 1024;

    public static string GetJournalDirectory(string vaultStoreDir) => Path.Combine(vaultStoreDir, "gcwal");

    public static void WriteBatch(
        string vaultStoreDir,
        int sequenceNumber,
        IReadOnlyDictionary<Guid, byte[]> blobs,
        byte[] manifestKey,
        string vaultId)
    {
        if (blobs.Count == 0)
            return;

        string dir = GetJournalDirectory(vaultStoreDir);
        Directory.CreateDirectory(dir);

        int plainLen = 9;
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
        byte[] aad = BuildAad(vaultId);

        string tmpPath = Path.Combine(dir, $"batch_{sequenceNumber:D8}.wal.tmp");
        string finalPath = Path.Combine(dir, $"batch_{sequenceNumber:D8}.wal");

        try
        {
            PayloadMagic.CopyTo(plaintext.AsSpan(0, 4));
            plaintext[4] = PayloadVersion;
            BinaryPrimitives.WriteInt32LittleEndian(plaintext.AsSpan(5, 4), blobs.Count);

            int pos = 9;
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

    public static void ReplayPendingIfAny(
        string vaultStoreDir,
        VaultManifest manifest,
        byte[] manifestKey,
        string vaultId,
        Action<string>? log = null)
    {
        string dir = GetJournalDirectory(vaultStoreDir);
        if (!Directory.Exists(dir))
            return;

        // Remove unfinalized temp batches; they never completed Flush(true) and never reached manifest.enc.
        foreach (string tmp in Directory.EnumerateFiles(dir, "*.wal.tmp"))
        {
            try { File.Delete(tmp); } catch { }
        }

        string[] walFiles = Directory.GetFiles(dir, "batch_*.wal")
            .OrderBy(p => Path.GetFileName(p), StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (walFiles.Length == 0)
        {
            TryDeleteEmptyDirectory(dir);
            return;
        }

        var activeBlobIds = manifest.Entries.Values
            .Where(e => !e.IsDirectory && e.BlobId != Guid.Empty)
            .Select(e => e.BlobId)
            .ToHashSet();

        var latestBlobs = new Dictionary<Guid, byte[]>();
        byte[] aad = BuildAad(vaultId);

        foreach (string walFile in walFiles)
        {
            byte[] raw = File.ReadAllBytes(walFile);
            if (raw.Length < VaultCrypto.NonceSizeBytes + VaultCrypto.TagSizeBytes + 9)
                throw new CryptographicException($"Truncated group journal '{Path.GetFileName(walFile)}'.");

            var nonce = raw.AsSpan(0, VaultCrypto.NonceSizeBytes);
            var tag = raw.AsSpan(VaultCrypto.NonceSizeBytes, VaultCrypto.TagSizeBytes);
            var ciphertext = raw.AsSpan(VaultCrypto.NonceSizeBytes + VaultCrypto.TagSizeBytes);
            byte[] plaintext = new byte[ciphertext.Length];

            try
            {
                using (var aes = new AesGcm(manifestKey, VaultCrypto.TagSizeBytes))
                    aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

                if (plaintext.Length < 9 ||
                    !plaintext.AsSpan(0, 4).SequenceEqual(PayloadMagic) ||
                    plaintext[4] != PayloadVersion)
                {
                    throw new InvalidDataException($"Invalid group journal header in '{Path.GetFileName(walFile)}'.");
                }

                int entryCount = BinaryPrimitives.ReadInt32LittleEndian(plaintext.AsSpan(5, 4));
                if (entryCount < 0)
                    throw new InvalidDataException($"Negative entry count in '{Path.GetFileName(walFile)}'.");

                int pos = 9;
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

                    if (activeBlobIds.Contains(blobId))
                    {
                        byte[] copy = plaintext.AsSpan(pos, fvbLen).ToArray();
                        latestBlobs[blobId] = copy;
                    }
                    pos += fvbLen;
                }

                if (pos != plaintext.Length)
                    throw new InvalidDataException($"Trailing garbage in '{Path.GetFileName(walFile)}'.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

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

                // This batch image supersedes any pre-batch .fvb/.wal state for the blob.
                try { if (File.Exists(stalePerBlobWal)) File.Delete(stalePerBlobWal); } catch { }
                File.Move(tmpBlobPath, finalBlobPath, overwrite: true);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kv.Value);
                try { if (File.Exists(tmpBlobPath)) File.Delete(tmpBlobPath); } catch { }
            }
        }

        DeleteAllBatchFiles(vaultStoreDir);
        if (latestBlobs.Count > 0)
            log?.Invoke($"Replayed {latestBlobs.Count} committed file(s) from group write-ahead journal.");
    }

    public static void DeleteAllBatchFiles(string vaultStoreDir)
    {
        string dir = GetJournalDirectory(vaultStoreDir);
        if (!Directory.Exists(dir))
            return;

        foreach (string f in Directory.EnumerateFiles(dir))
        {
            try { File.Delete(f); } catch { }
        }
        TryDeleteEmptyDirectory(dir);
    }

    private static void TryDeleteEmptyDirectory(string dir)
    {
        try { Directory.Delete(dir, recursive: false); } catch { }
    }

    private static byte[] BuildAad(string vaultId) =>
        Encoding.UTF8.GetBytes($"FolderVault:v2:GCWAL:{vaultId}");
}

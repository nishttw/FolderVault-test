using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace FolderVault.Crypto;

/// <summary>
/// Hardened v2.3 ChunkedFileStore with Transaction-Level Multi-Chunk WAL (FVTX):
///
/// Binary layout of <blobId>.fvb.wal (FVTX v2.3):
///   [0..4)     Magic "FVTX"
///   [4..20)    BlobId (16 bytes)
///   [20..28)   NewLogicalLength (Int64 LE)
///   [28..32)   EntryCount (Int32 LE; 0 = truncate-to-zero transaction)
///   For each entry i in 0..EntryCount-1:
///     [+0..+8)   ChunkIndex (Int64 LE)
///     [+8..+12)  RecordLength (Int32 LE = 28 + plainLen)
///     [+12..+12+RecordLength) EncryptedChunkRecord (12B Nonce || 16B Tag || Ciphertext)
///   [end-32..end) HMAC-SHA256(HeaderMacKey, WAL[0..end-32))  <-- Single atomic commit marker!
///
/// Crash-consistency guarantee across multi-chunk Write() and SetLength():
///   1. ALL encrypted chunk records for the entire operation are written and flushed into ONE
///      HMAC-authenticated FVTX transaction journal BEFORE any chunk in .fvb is modified.
///   2. Chunks are applied to .fvb followed by the authenticated 64-byte FVB2 header and Flush(true).
///   3. When deferWalCleanup=true, .wal is retained on disk across ALL intermediate chunks until
///      manifest.enc has been durably committed and CompletePendingWalCleanup() is invoked.
///   4. Power loss after ANY intermediate chunk leaves the complete FVTX journal on disk so
///      startup recovery replays all chunks idempotently and reconciles manifest.enc.
/// </summary>
public sealed class ChunkedFileStore : IDisposable
{
    public const int HeaderDataSize = 32;
    public const int HeaderMacSize = 32;
    public const int HeaderSize = HeaderDataSize + HeaderMacSize; // 64 bytes
    public const int PlaintextChunkSize = 65536; // 64 KiB
    public const int ChunkOverhead = VaultCrypto.NonceSizeBytes + VaultCrypto.TagSizeBytes; // 28 bytes
    public const int EncryptedChunkStride = ChunkOverhead + PlaintextChunkSize; // 65564 bytes
    public const int MaxChunksPerTransaction = 256; // 16 MiB plaintext per WAL transaction

    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("FVB2");
    private static readonly byte[] TxWalMagic = Encoding.ASCII.GetBytes("FVTX");

    private readonly string _blobPath;
    private readonly string _walPath;
    private readonly Guid _blobId;
    private readonly MemoryHardening.PinnedKeyBuffer _fileKey;
    private readonly MemoryHardening.PinnedKeyBuffer _headerMacKey;
    private readonly FileStream _stream;
    private readonly AesGcm _aes;
    private readonly object _ioLock = new();
    private long _logicalLength;
    private bool _dirtyForFlush;
    private bool _disposed;

    public bool SuppressFlushOnDispose { get; set; }

    public long LogicalLength
    {
        get { lock (_ioLock) return _logicalLength; }
    }

    private sealed class PreparedChunkRecord
    {
        public required long ChunkIndex { get; init; }
        public required byte[] EncryptedRecord { get; init; }
    }

    private ChunkedFileStore(
        string blobPath,
        Guid blobId,
        MemoryHardening.PinnedKeyBuffer fileKey,
        MemoryHardening.PinnedKeyBuffer headerMacKey,
        FileStream stream,
        long logicalLength)
    {
        _blobPath = blobPath;
        _walPath = blobPath + ".wal";
        _blobId = blobId;
        _fileKey = fileKey;
        _headerMacKey = headerMacKey;
        _stream = stream;
        _aes = new AesGcm(_fileKey.Bytes, VaultCrypto.TagSizeBytes);
        _logicalLength = logicalLength;
    }

    public static ChunkedFileStore CreateNew(
        string blobPath,
        Guid blobId,
        byte[] contentRootKey,
        bool flushToDisk = true)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(blobPath)!);
        byte[] rawFileKey = VaultCrypto.DeriveFileKey(contentRootKey, blobId);
        byte[] rawMacKey = VaultCrypto.DeriveHeaderMacKey(rawFileKey, blobId);
        var pinnedFileKey = new MemoryHardening.PinnedKeyBuffer(rawFileKey);
        var pinnedMacKey = new MemoryHardening.PinnedKeyBuffer(rawMacKey);
        CryptographicOperations.ZeroMemory(rawFileKey);
        CryptographicOperations.ZeroMemory(rawMacKey);

        var stream = new FileStream(blobPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.RandomAccess);
        try
        {
            WriteAuthenticatedHeaderInternal(stream, blobId, 0, pinnedMacKey.Bytes);
            if (flushToDisk)
                stream.Flush(flushToDisk: true);
            return new ChunkedFileStore(blobPath, blobId, pinnedFileKey, pinnedMacKey, stream, 0)
            {
                _dirtyForFlush = !flushToDisk
            };
        }
        catch
        {
            stream.Dispose();
            pinnedFileKey.Dispose();
            pinnedMacKey.Dispose();
            throw;
        }
    }

    public static ChunkedFileStore OpenExisting(
        string blobPath,
        Guid blobId,
        byte[] contentRootKey,
        long? expectedManifestLength = null,
        bool keepWalOnRecovery = false)
    {
        byte[] rawFileKey = VaultCrypto.DeriveFileKey(contentRootKey, blobId);
        byte[] rawMacKey = VaultCrypto.DeriveHeaderMacKey(rawFileKey, blobId);
        var pinnedFileKey = new MemoryHardening.PinnedKeyBuffer(rawFileKey);
        var pinnedMacKey = new MemoryHardening.PinnedKeyBuffer(rawMacKey);
        CryptographicOperations.ZeroMemory(rawFileKey);
        CryptographicOperations.ZeroMemory(rawMacKey);

        var stream = new FileStream(blobPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.RandomAccess);
        try
        {
            string walPath = blobPath + ".wal";
            if (File.Exists(walPath))
                RecoverTransactionWalInternal(stream, walPath, blobId, pinnedMacKey.Bytes, keepWalOnRecovery);

            byte[] header = new byte[HeaderSize];
            stream.Seek(0, SeekOrigin.Begin);
            int read = ReadExact(stream, header);
            if (read != HeaderSize || !header.AsSpan(0, 4).SequenceEqual(Magic))
                throw new CryptographicException("Corrupted or invalid FVB2 blob header.");

            byte[] expectedMac = HMACSHA256.HashData(pinnedMacKey.Bytes, header.AsSpan(0, HeaderDataSize));
            if (!CryptographicOperations.FixedTimeEquals(expectedMac, header.AsSpan(HeaderDataSize, HeaderMacSize)))
                throw new CryptographicException("FVB2 header authentication failed: file header or length was tampered with.");

            Guid headerId = new Guid(header.AsSpan(4, 16));
            if (headerId != blobId)
                throw new CryptographicException("Blob ID mismatch: file may have been swapped.");

            uint chunkSize = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(20, 4));
            if (chunkSize != PlaintextChunkSize)
                throw new CryptographicException($"Unsupported chunk size {chunkSize}.");

            long logicalLen = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(24, 8));
            if (logicalLen < 0)
                throw new CryptographicException("Invalid negative logical length in header.");

            long expectedPhysicalSize = CalculatePhysicalSize(logicalLen);
            if (stream.Length < expectedPhysicalSize)
                throw new CryptographicException("Blob file is truncated relative to its authenticated header length.");

            if (expectedManifestLength.HasValue && expectedManifestLength.Value != logicalLen)
                throw new CryptographicException(
                    $"Manifest size mismatch (manifest={expectedManifestLength.Value}, blob={logicalLen}): possible truncation or rollback attack.");

            return new ChunkedFileStore(blobPath, blobId, pinnedFileKey, pinnedMacKey, stream, logicalLen);
        }
        catch
        {
            stream.Dispose();
            pinnedFileKey.Dispose();
            pinnedMacKey.Dispose();
            throw;
        }
    }

    public int Read(long offset, Span<byte> destination)
    {
        lock (_ioLock)
        {
            ThrowIfDisposed();
            if (offset < 0 || offset >= _logicalLength || destination.Length == 0)
                return 0;

            int toRead = (int)Math.Min(destination.Length, _logicalLength - offset);
            int totalRead = 0;

            byte[] rawBuf = ArrayPool<byte>.Shared.Rent(EncryptedChunkStride);
            byte[] plainBuf = ArrayPool<byte>.Shared.Rent(PlaintextChunkSize);
            try
            {
                while (totalRead < toRead)
                {
                    long pos = offset + totalRead;
                    long chunkIndex = pos / PlaintextChunkSize;
                    int offsetInChunk = (int)(pos % PlaintextChunkSize);
                    int copyLen = Math.Min(toRead - totalRead, PlaintextChunkSize - offsetInChunk);

                    int plainLen = DecryptChunkIntoInternal(_aes, chunkIndex, plainBuf, rawBuf);
                    plainBuf.AsSpan(offsetInChunk, Math.Min(copyLen, plainLen - offsetInChunk))
                        .CopyTo(destination.Slice(totalRead, copyLen));

                    totalRead += copyLen;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBuf.AsSpan(0, PlaintextChunkSize));
                CryptographicOperations.ZeroMemory(rawBuf.AsSpan(0, EncryptedChunkStride));
                ArrayPool<byte>.Shared.Return(plainBuf);
                ArrayPool<byte>.Shared.Return(rawBuf);
            }

            return totalRead;
        }
    }

    /// <summary>
    /// Writes plaintext bytes using bounded multi-chunk FVTX transaction journals (at most 256 chunks / 16 MiB each).
    /// Covers any gap-extension + all touched chunks in ordered, individually consistent transactions.
    /// Optional onAfterChunkApplied(appliedIndex) is a test hook for simulating power loss after
    /// any intermediate chunk write.
    /// </summary>
    public int Write(
        long offset,
        ReadOnlySpan<byte> source,
        bool deferWalCleanup = false,
        Action<int>? onAfterChunkApplied = null)
    {
        return WriteInternal(offset, source, deferWalCleanup, bypassWal: false, flushToDisk: true, onAfterChunkApplied);
    }

    public int WriteDeferred(long offset, ReadOnlySpan<byte> source)
    {
        return WriteInternal(offset, source, deferWalCleanup: false, bypassWal: true, flushToDisk: false, onAfterChunkApplied: null);
    }

    private int WriteInternal(
        long offset,
        ReadOnlySpan<byte> source,
        bool deferWalCleanup,
        bool bypassWal,
        bool flushToDisk,
        Action<int>? onAfterChunkApplied)
    {
        lock (_ioLock)
        {
            ThrowIfDisposed();
            if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
            if (source.Length == 0) return 0;

            long writeEnd = offset + source.Length;
            long firstChunk = (offset > _logicalLength)
                ? (_logicalLength / PlaintextChunkSize)
                : (offset / PlaintextChunkSize);
            long lastChunk = (writeEnd - 1) / PlaintextChunkSize;

            int initialCapacity = (int)Math.Min(MaxChunksPerTransaction, lastChunk - firstChunk + 1);
            var prepared = new List<PreparedChunkRecord>(initialCapacity);
            byte[] plainBuf = ArrayPool<byte>.Shared.Rent(PlaintextChunkSize);
            int appliedBase = 0;

            try
            {
                for (long batchStart = firstChunk; batchStart <= lastChunk; batchStart += MaxChunksPerTransaction)
                {
                    long batchEnd = Math.Min(lastChunk, batchStart + MaxChunksPerTransaction - 1);
                    bool isFinalBatch = batchEnd == lastChunk;
                    long batchEndOffset = isFinalBatch
                        ? writeEnd
                        : (batchEnd + 1L) * PlaintextChunkSize;
                    long batchLogicalLength = Math.Max(_logicalLength, batchEndOffset);

                    prepared.Clear();
                    for (long chunkIndex = batchStart; chunkIndex <= batchEnd; chunkIndex++)
                    {
                        long chunkStart = chunkIndex * PlaintextChunkSize;
                        int existingLen = GetChunkPlaintextLength(chunkIndex, _logicalLength);
                        int targetLen = GetChunkPlaintextLength(chunkIndex, batchLogicalLength);
                        if (targetLen <= 0) continue;

                        Span<byte> plainChunk = plainBuf.AsSpan(0, targetLen);
                        plainChunk.Clear();

                        if (existingLen > 0)
                        {
                            byte[] existing = DecryptChunkInternal(chunkIndex);
                            try { existing.AsSpan(0, Math.Min(existingLen, targetLen)).CopyTo(plainChunk); }
                            finally { CryptographicOperations.ZeroMemory(existing); }
                        }

                        // Overlay any overlapping bytes from source onto plainChunk
                        long overlapStart = Math.Max(chunkStart, offset);
                        long overlapEnd = Math.Min(chunkStart + targetLen, writeEnd);
                        if (overlapStart < overlapEnd)
                        {
                            int srcOff = (int)(overlapStart - offset);
                            int dstOff = (int)(overlapStart - chunkStart);
                            int len = (int)(overlapEnd - overlapStart);
                            source.Slice(srcOff, len).CopyTo(plainChunk.Slice(dstOff, len));
                        }

                        prepared.Add(new PreparedChunkRecord
                        {
                            ChunkIndex = chunkIndex,
                            EncryptedRecord = EncryptChunkRecordInternal(_aes, chunkIndex, plainChunk)
                        });
                    }

                    CommitTransactionViaWalInternal(
                        prepared,
                        batchLogicalLength,
                        keepWalOnDisk: isFinalBatch && deferWalCleanup,
                        onAfterChunkApplied: onAfterChunkApplied,
                        chunkEventOffset: appliedBase,
                        bypassWal: bypassWal,
                        flushToDisk: flushToDisk);

                    _logicalLength = batchLogicalLength;
                    appliedBase += prepared.Count;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBuf.AsSpan(0, PlaintextChunkSize));
                ArrayPool<byte>.Shared.Return(plainBuf);
            }

            return source.Length;
        }
    }

    /// <summary>
    /// Resizes the file as ONE atomic multi-chunk FVTX transaction journal (v2.3 Issue #1).
    /// </summary>
    public void SetLength(
        long newLength,
        bool deferWalCleanup = false,
        Action<int>? onAfterChunkApplied = null)
    {
        lock (_ioLock)
        {
            ThrowIfDisposed();
            SetLengthInternal(newLength, deferWalCleanup, onAfterChunkApplied);
        }
    }

    public void CompletePendingWalCleanup()
    {
        lock (_ioLock)
        {
            if (_disposed) return;
            try
            {
                if (File.Exists(_walPath))
                    File.Delete(_walPath);
            }
            catch { }
        }
    }

    public void Flush()
    {
        lock (_ioLock)
        {
            ThrowIfDisposed();
            _stream.Flush(flushToDisk: true);
            _dirtyForFlush = false;
        }
    }

    public byte[]? SnapshotRawBytesIfAtMost(int maxBytes)
    {
        lock (_ioLock)
        {
            ThrowIfDisposed();
            _stream.Flush(flushToDisk: false);
            long len = _stream.Length;
            if (len > maxBytes)
                return null;
            byte[] buf = new byte[(int)len];
            _stream.Seek(0, SeekOrigin.Begin);
            int read = ReadExact(_stream, buf);
            if (read != buf.Length)
                throw new EndOfStreamException($"Expected {buf.Length} bytes in '{_blobPath}', read {read}.");
            return buf;
        }
    }

    private void SetLengthInternal(long newLength, bool deferWalCleanup, Action<int>? onAfterChunkApplied)
    {
        if (newLength < 0) throw new ArgumentOutOfRangeException(nameof(newLength));
        if (newLength == _logicalLength) return;

        var prepared = new List<PreparedChunkRecord>();

        if (newLength == 0)
        {
            // EntryCount = 0 represents a truncate-to-zero transaction
            CommitTransactionViaWalInternal(prepared, 0, keepWalOnDisk: deferWalCleanup, onAfterChunkApplied: onAfterChunkApplied);
            _logicalLength = 0;
            return;
        }

        if (newLength < _logicalLength)
        {
            long lastChunkIndex = (newLength - 1) / PlaintextChunkSize;
            int tailLen = (int)(newLength - lastChunkIndex * PlaintextChunkSize);
            byte[] existing = DecryptChunkInternal(lastChunkIndex);
            try
            {
                prepared.Add(new PreparedChunkRecord
                {
                    ChunkIndex = lastChunkIndex,
                    EncryptedRecord = EncryptChunkRecordInternal(_aes, lastChunkIndex, existing.AsSpan(0, tailLen))
                });
            }
            finally
            {
                CryptographicOperations.ZeroMemory(existing);
            }

            CommitTransactionViaWalInternal(prepared, newLength, keepWalOnDisk: deferWalCleanup, onAfterChunkApplied: onAfterChunkApplied);
            _logicalLength = newLength;
        }
        else
        {
            // Zero-extend in ordered WAL batches of at most MaxChunksPerTransaction (16 MiB)
            long firstChunk = _logicalLength / PlaintextChunkSize;
            long lastChunk = (newLength - 1) / PlaintextChunkSize;
            byte[] plainBuf = ArrayPool<byte>.Shared.Rent(PlaintextChunkSize);
            int appliedBase = 0;

            try
            {
                for (long batchStart = firstChunk; batchStart <= lastChunk; batchStart += MaxChunksPerTransaction)
                {
                    long batchEnd = Math.Min(lastChunk, batchStart + MaxChunksPerTransaction - 1);
                    bool isFinalBatch = batchEnd == lastChunk;
                    long batchLogicalLength = isFinalBatch
                        ? newLength
                        : (batchEnd + 1L) * PlaintextChunkSize;

                    prepared.Clear();
                    for (long chunkIndex = batchStart; chunkIndex <= batchEnd; chunkIndex++)
                    {
                        int existingLen = GetChunkPlaintextLength(chunkIndex, _logicalLength);
                        int targetLen = GetChunkPlaintextLength(chunkIndex, batchLogicalLength);
                        if (targetLen <= 0) continue;

                        Span<byte> plainChunk = plainBuf.AsSpan(0, targetLen);
                        plainChunk.Clear();

                        if (existingLen > 0)
                        {
                            byte[] existing = DecryptChunkInternal(chunkIndex);
                            try { existing.AsSpan(0, existingLen).CopyTo(plainChunk); }
                            finally { CryptographicOperations.ZeroMemory(existing); }
                        }

                        prepared.Add(new PreparedChunkRecord
                        {
                            ChunkIndex = chunkIndex,
                            EncryptedRecord = EncryptChunkRecordInternal(_aes, chunkIndex, plainChunk)
                        });
                    }

                    CommitTransactionViaWalInternal(
                        prepared,
                        batchLogicalLength,
                        keepWalOnDisk: isFinalBatch && deferWalCleanup,
                        onAfterChunkApplied: onAfterChunkApplied,
                        chunkEventOffset: appliedBase);

                    _logicalLength = batchLogicalLength;
                    appliedBase += prepared.Count;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBuf.AsSpan(0, PlaintextChunkSize));
                ArrayPool<byte>.Shared.Return(plainBuf);
            }
        }
    }

    private byte[] EncryptChunkRecordInternal(AesGcm aes, long chunkIndex, ReadOnlySpan<byte> plaintext)
    {
        byte[] record = new byte[ChunkOverhead + plaintext.Length];
        Span<byte> nonce = record.AsSpan(0, VaultCrypto.NonceSizeBytes);
        Span<byte> tag = record.AsSpan(VaultCrypto.NonceSizeBytes, VaultCrypto.TagSizeBytes);
        Span<byte> ciphertext = record.AsSpan(ChunkOverhead);

        RandomNumberGenerator.Fill(nonce);

        Span<byte> aad = stackalloc byte[28];
        BuildChunkAad(aad, _blobId, chunkIndex);

        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        return record;
    }

    /// <summary>
    /// Streams chunk records into an FVTX WAL with HMAC commit marker, flushes WAL to disk,
    /// then applies every chunk + authenticated header to .fvb. Retains .wal on disk whenever
    /// keepWalOnDisk=true until manifest.enc commits.
    /// </summary>
    private void CommitTransactionViaWalInternal(
        List<PreparedChunkRecord> entries,
        long newLogicalLength,
        bool keepWalOnDisk,
        Action<int>? onAfterChunkApplied,
        int chunkEventOffset = 0,
        bool bypassWal = false,
        bool flushToDisk = true)
    {
        if (entries.Count > MaxChunksPerTransaction)
            throw new ArgumentOutOfRangeException(nameof(entries), $"WAL transaction exceeds {MaxChunksPerTransaction} chunks.");

        if (!bypassWal)
        {
            Span<byte> walHeader = stackalloc byte[32];
            TxWalMagic.CopyTo(walHeader[..4]);
            _blobId.TryWriteBytes(walHeader.Slice(4, 16));
            BinaryPrimitives.WriteInt64LittleEndian(walHeader.Slice(20, 8), newLogicalLength);
            BinaryPrimitives.WriteInt32LittleEndian(walHeader.Slice(28, 4), entries.Count);

            Span<byte> entryHeader = stackalloc byte[12];
            byte[] walMac;

            // Step 1: Durably commit the FVTX transaction journal BEFORE touching .fvb
            using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, _headerMacKey.Bytes))
            using (var walStream = new FileStream(_walPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                hmac.AppendData(walHeader);
                walStream.Write(walHeader);

                foreach (var e in entries)
                {
                    BinaryPrimitives.WriteInt64LittleEndian(entryHeader[..8], e.ChunkIndex);
                    BinaryPrimitives.WriteInt32LittleEndian(entryHeader.Slice(8, 4), e.EncryptedRecord.Length);
                    hmac.AppendData(entryHeader);
                    hmac.AppendData(e.EncryptedRecord);
                    walStream.Write(entryHeader);
                    walStream.Write(e.EncryptedRecord);
                }

                walMac = hmac.GetHashAndReset();
                walStream.Write(walMac);
                walStream.Flush(flushToDisk: true);
            }
        }

        // Step 2: Apply all chunks to .fvb, then write the authenticated header and flush once
        for (int i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            long diskOffset = HeaderSize + e.ChunkIndex * (long)EncryptedChunkStride;
            if (_stream.Position != diskOffset)
                _stream.Seek(diskOffset, SeekOrigin.Begin);
            _stream.Write(e.EncryptedRecord);
            onAfterChunkApplied?.Invoke(chunkEventOffset + i);
        }

        // Step 3: Write authenticated header & adjust physical length if shrinking, then flush once
        WriteAuthenticatedHeaderInternal(_stream, _blobId, newLogicalLength, _headerMacKey.Bytes);
        long expectedPhys = CalculatePhysicalSize(newLogicalLength);
        if (_stream.Length > expectedPhys)
            _stream.SetLength(expectedPhys);

        if (flushToDisk)
        {
            _stream.Flush(flushToDisk: true);
            _dirtyForFlush = false;
        }
        else
        {
            _dirtyForFlush = true;
        }

        // Step 4: Delete .wal only if caller did not defer cleanup until manifest.enc commit
        if (!bypassWal && !keepWalOnDisk)
            try { File.Delete(_walPath); } catch { }
    }

    private static void RecoverTransactionWalInternal(
        FileStream blobStream,
        string walPath,
        Guid blobId,
        byte[] headerMacKey,
        bool keepWalOnRecovery)
    {
        byte[] wal = File.ReadAllBytes(walPath);
        if (wal.Length < 32 + HeaderMacSize || !wal.AsSpan(0, 4).SequenceEqual(TxWalMagic))
        {
            File.Delete(walPath);
            return;
        }

        int bodyLen = wal.Length - HeaderMacSize;
        byte[] expectedMac = HMACSHA256.HashData(headerMacKey, wal.AsSpan(0, bodyLen));
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, wal.AsSpan(bodyLen, HeaderMacSize)))
        {
            File.Delete(walPath);
            return;
        }

        Guid walBlobId = new Guid(wal.AsSpan(4, 16));
        if (walBlobId != blobId)
        {
            File.Delete(walPath);
            return;
        }

        long newLogicalLength = BinaryPrimitives.ReadInt64LittleEndian(wal.AsSpan(20, 8));
        int entryCount = BinaryPrimitives.ReadInt32LittleEndian(wal.AsSpan(28, 4));
        if (newLogicalLength < 0 || entryCount < 0)
        {
            File.Delete(walPath);
            return;
        }

        // Validate all entries before replaying any
        long cursor = 32;
        var parsed = new List<(long ChunkIndex, int Offset, int Len)>(entryCount);
        for (int i = 0; i < entryCount; i++)
        {
            if (cursor + 12L > bodyLen)
            {
                File.Delete(walPath);
                return;
            }
            long chunkIdx = BinaryPrimitives.ReadInt64LittleEndian(wal.AsSpan((int)cursor, 8));
            int recLen = BinaryPrimitives.ReadInt32LittleEndian(wal.AsSpan((int)cursor + 8, 4));
            if (chunkIdx < 0 || recLen < ChunkOverhead || cursor + 12L + recLen > bodyLen)
            {
                File.Delete(walPath);
                return;
            }
            parsed.Add((chunkIdx, (int)(cursor + 12), recLen));
            cursor += 12L + recLen;
        }

        if (cursor != bodyLen)
        {
            File.Delete(walPath);
            return;
        }

        // Replay all entries idempotently onto .fvb
        foreach (var (chunkIdx, off, len) in parsed)
        {
            long diskOffset = HeaderSize + chunkIdx * (long)EncryptedChunkStride;
            blobStream.Seek(diskOffset, SeekOrigin.Begin);
            blobStream.Write(wal, off, len);
        }

        WriteAuthenticatedHeaderInternal(blobStream, blobId, newLogicalLength, headerMacKey);
        long expectedPhys = CalculatePhysicalSize(newLogicalLength);
        if (blobStream.Length > expectedPhys)
            blobStream.SetLength(expectedPhys);
        blobStream.Flush(flushToDisk: true);

        if (!keepWalOnRecovery)
            File.Delete(walPath);
    }

    private byte[] DecryptChunkInternal(long chunkIndex)
    {
        int expectedPlainLen = GetChunkPlaintextLength(chunkIndex, _logicalLength);
        if (expectedPlainLen <= 0)
            return Array.Empty<byte>();

        byte[] raw = ArrayPool<byte>.Shared.Rent(ChunkOverhead + expectedPlainLen);
        byte[] plaintext = new byte[expectedPlainLen];
        try
        {
            DecryptChunkIntoInternal(_aes, chunkIndex, plaintext, raw);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw.AsSpan(0, ChunkOverhead + expectedPlainLen));
            ArrayPool<byte>.Shared.Return(raw);
        }
    }

    private int DecryptChunkIntoInternal(AesGcm aes, long chunkIndex, Span<byte> plaintextDest, byte[] rawScratch)
    {
        int expectedPlainLen = GetChunkPlaintextLength(chunkIndex, _logicalLength);
        if (expectedPlainLen <= 0)
            return 0;

        long diskOffset = HeaderSize + chunkIndex * (long)EncryptedChunkStride;
        int diskLen = ChunkOverhead + expectedPlainLen;
        if (_stream.Position != diskOffset)
            _stream.Seek(diskOffset, SeekOrigin.Begin);

        int read = ReadExact(_stream, rawScratch, diskLen);
        if (read != diskLen)
            throw new CryptographicException($"Truncated ciphertext at chunk {chunkIndex}.");

        ReadOnlySpan<byte> nonce = rawScratch.AsSpan(0, VaultCrypto.NonceSizeBytes);
        ReadOnlySpan<byte> tag = rawScratch.AsSpan(VaultCrypto.NonceSizeBytes, VaultCrypto.TagSizeBytes);
        ReadOnlySpan<byte> ciphertext = rawScratch.AsSpan(ChunkOverhead, expectedPlainLen);

        Span<byte> aad = stackalloc byte[28];
        BuildChunkAad(aad, _blobId, chunkIndex);

        aes.Decrypt(nonce, ciphertext, tag, plaintextDest[..expectedPlainLen], aad);
        return expectedPlainLen;
    }

    public static long CalculatePhysicalSize(long logicalLength)
    {
        if (logicalLength <= 0) return HeaderSize;
        long fullChunks = logicalLength / PlaintextChunkSize;
        int tail = (int)(logicalLength % PlaintextChunkSize);
        return tail == 0
            ? HeaderSize + fullChunks * (long)EncryptedChunkStride
            : HeaderSize + fullChunks * (long)EncryptedChunkStride + ChunkOverhead + tail;
    }

    private static int GetChunkPlaintextLength(long chunkIndex, long logicalLength)
    {
        long chunkStart = chunkIndex * (long)PlaintextChunkSize;
        return chunkStart >= logicalLength ? 0 : (int)Math.Min(PlaintextChunkSize, logicalLength - chunkStart);
    }

    private static void WriteAuthenticatedHeaderInternal(FileStream stream, Guid blobId, long logicalLength, byte[] headerMacKey)
    {
        byte[] header = new byte[HeaderSize];
        Magic.CopyTo(header.AsSpan(0, 4));
        blobId.TryWriteBytes(header.AsSpan(4, 16));
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(20, 4), PlaintextChunkSize);
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(24, 8), logicalLength);

        byte[] mac = HMACSHA256.HashData(headerMacKey, header.AsSpan(0, HeaderDataSize));
        mac.CopyTo(header.AsSpan(HeaderDataSize, HeaderMacSize));

        stream.Seek(0, SeekOrigin.Begin);
        stream.Write(header);
    }

    private static void BuildChunkAad(Span<byte> aad, Guid blobId, long chunkIndex)
    {
        Magic.CopyTo(aad[..4]);
        blobId.TryWriteBytes(aad.Slice(4, 16));
        BinaryPrimitives.WriteInt64LittleEndian(aad.Slice(20, 8), chunkIndex);
    }

    private static int ReadExact(Stream stream, byte[] buffer)
        => ReadExact(stream, buffer, buffer.Length);

    private static int ReadExact(Stream stream, byte[] buffer, int count)
    {
        int total = 0;
        while (total < count)
        {
            int n = stream.Read(buffer, total, count - total);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(ChunkedFileStore));
    }

    public void Dispose()
    {
        lock (_ioLock)
        {
            if (_disposed) return;
            _disposed = true;
            try
            {
                if (!SuppressFlushOnDispose && _dirtyForFlush)
                    _stream.Flush(flushToDisk: true);
            }
            finally
            {
                _aes.Dispose();
                _stream.Dispose();
                _fileKey.Dispose();
                _headerMacKey.Dispose();
            }
        }
    }
}

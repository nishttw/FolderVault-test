using System.Buffers.Binary;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using FolderVault.Crypto;
using FolderVault.FileSystem;
using FolderVault.Models;
using Xunit;

namespace FolderVault.Tests;

public sealed class VaultCryptoTests : IDisposable
{
    private readonly string _tempDir;

    public VaultCryptoTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "FolderVaultV23CryptoTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    private static SecureString ToSecure(string text)
    {
        var ss = new SecureString();
        foreach (char c in text) ss.AppendChar(c);
        ss.MakeReadOnly();
        return ss;
    }

    [Fact]
    public void MasterKeyWrapAndUnwrap_WithSecureString_WorksAndRejectsWrongPassword()
    {
        var meta = new VaultMetadata
        {
            FormatVersion = 2,
            VaultId = Guid.NewGuid().ToString("N"),
            DisplayName = "Taxes",
            OriginalFolderPath = @"C:\Vaults\Taxes",
            KdfMemoryKiB = 16384,
            KdfIterations = 2,
            KdfParallelism = 2
        };

        using var goodPw = ToSecure("CorrectHorseBatteryStaple!");
        using var wrongPw = ToSecure("WrongPassword123!");

        byte[] mk = VaultCrypto.CreateWrappedMasterKey(goodPw, meta);
        try
        {
            byte[]? unwrapped = VaultCrypto.TryUnwrapMasterKey(goodPw, meta);
            Assert.NotNull(unwrapped);
            Assert.Equal(mk, unwrapped);
            Assert.Null(VaultCrypto.TryUnwrapMasterKey(wrongPw, meta));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mk);
        }
    }

    [Fact]
    public void VaultMetadataTampering_KdfBoundsAndPathAad_AreRejected()
    {
        var meta = new VaultMetadata
        {
            FormatVersion = 2,
            VaultId = Guid.NewGuid().ToString("N"),
            OriginalFolderPath = @"C:\Vaults\Original",
            KdfMemoryKiB = 16384,
            KdfIterations = 2,
            KdfParallelism = 2
        };

        byte[] pw = Encoding.UTF8.GetBytes("AuditFix3#2026");
        byte[] mk = VaultCrypto.CreateWrappedMasterKey(pw, meta);
        CryptographicOperations.ZeroMemory(mk);

        meta.KdfMemoryKiB = 1_000_000_000;
        Assert.Throws<CryptographicException>(() => VaultCrypto.TryUnwrapMasterKey(pw, meta));

        meta.KdfMemoryKiB = 16384;
        meta.OriginalFolderPath = @"C:\Temp\Hijacked";
        Assert.Null(VaultCrypto.TryUnwrapMasterKey(pw, meta));
    }

    [Fact]
    public void Fvb2HeaderTampering_AndSilentTruncationAttack_AreRejected()
    {
        byte[] contentRootKey = RandomNumberGenerator.GetBytes(32);
        Guid blobId = Guid.NewGuid();
        string blobPath = Path.Combine(_tempDir, blobId.ToString("N") + ".fvb");

        byte[] payload = RandomNumberGenerator.GetBytes(150_000);
        using (var store = ChunkedFileStore.CreateNew(blobPath, blobId, contentRootKey))
        {
            store.Write(0, payload);
            store.Flush();
        }

        byte[] raw = File.ReadAllBytes(blobPath);
        byte[] forged = new byte[ChunkedFileStore.HeaderSize + ChunkedFileStore.EncryptedChunkStride];
        Buffer.BlockCopy(raw, 0, forged, 0, forged.Length);
        BinaryPrimitives.WriteInt64LittleEndian(forged.AsSpan(24, 8), ChunkedFileStore.PlaintextChunkSize);
        File.WriteAllBytes(blobPath, forged);

        Assert.ThrowsAny<CryptographicException>(() =>
            ChunkedFileStore.OpenExisting(blobPath, blobId, contentRootKey, expectedManifestLength: 150_000));

        File.WriteAllBytes(blobPath, raw);
        Assert.ThrowsAny<CryptographicException>(() =>
            ChunkedFileStore.OpenExisting(blobPath, blobId, contentRootKey, expectedManifestLength: 100_000));
    }

    [Theory]
    [InlineData(0)] // Power loss immediately after intermediate chunk 0 of 3
    [InlineData(1)] // Power loss immediately after intermediate chunk 1 of 3
    [InlineData(2)] // Power loss immediately after chunk 2 of 3 (before header/manifest commit)
    public void MultiChunkWrite_PowerLossAfterEachIntermediateChunk_RecoversAllChunksAtomically(int failAfterChunkIndex)
    {
        // Regression test for v2.3 Issue #1: transaction-level FVTX WAL covers ALL chunks
        byte[] contentRootKey = RandomNumberGenerator.GetBytes(32);
        Guid blobId = Guid.NewGuid();
        string blobPath = Path.Combine(_tempDir, blobId.ToString("N") + ".fvb");
        string walPath = blobPath + ".wal";

        // 150,000 bytes spans 3 chunks (65536 + 65536 + 18928)
        byte[] payload = RandomNumberGenerator.GetBytes(150_000);

        using (var store = ChunkedFileStore.CreateNew(blobPath, blobId, contentRootKey))
        {
            Assert.Throws<IOException>(() =>
            {
                store.Write(
                    0,
                    payload,
                    deferWalCleanup: true,
                    onAfterChunkApplied: idx =>
                    {
                        if (idx == failAfterChunkIndex)
                            throw new IOException($"Simulated power cut after intermediate chunk {idx}");
                    });
            });
        }

        // The complete FVTX transaction journal MUST still exist on disk!
        Assert.True(File.Exists(walPath), $"FVTX WAL missing after simulated power cut at chunk {failAfterChunkIndex}!");

        // Startup recovery opens with keepWalOnRecovery=true -> replays ALL 3 chunks & keeps WAL until manifest commit
        using (var recovered = ChunkedFileStore.OpenExisting(
                   blobPath,
                   blobId,
                   contentRootKey,
                   expectedManifestLength: null,
                   keepWalOnRecovery: true))
        {
            Assert.True(File.Exists(walPath));
            Assert.Equal(payload.Length, recovered.LogicalLength);

            byte[] readBack = new byte[payload.Length];
            int n = recovered.Read(0, readBack);
            Assert.Equal(payload.Length, n);
            Assert.Equal(payload, readBack);

            recovered.CompletePendingWalCleanup();
            Assert.False(File.Exists(walPath));
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void MultiChunkSetLengthExtend_PowerLossAfterIntermediateChunk_RecoversFullLength(int failAfterChunkIndex)
    {
        // Regression test for v2.3 Issue #1 on SetLengthInternal()
        byte[] contentRootKey = RandomNumberGenerator.GetBytes(32);
        Guid blobId = Guid.NewGuid();
        string blobPath = Path.Combine(_tempDir, blobId.ToString("N") + ".fvb");
        string walPath = blobPath + ".wal";

        using (var store = ChunkedFileStore.CreateNew(blobPath, blobId, contentRootKey))
        {
            Assert.Throws<IOException>(() =>
            {
                store.SetLength(
                    140_000,
                    deferWalCleanup: true,
                    onAfterChunkApplied: idx =>
                    {
                        if (idx == failAfterChunkIndex)
                            throw new IOException($"Simulated power cut during SetLength at chunk {idx}");
                    });
            });
        }

        Assert.True(File.Exists(walPath));
        using (var recovered = ChunkedFileStore.OpenExisting(blobPath, blobId, contentRootKey, expectedManifestLength: null))
        {
            Assert.Equal(140_000, recovered.LogicalLength);
            Assert.False(File.Exists(walPath));
        }
    }

    [Fact]
    public void StartupWalRecovery_KeepsWalUntilManifestCommit_SurvivingDoublePowerFailure()
    {
        byte[] contentRootKey = RandomNumberGenerator.GetBytes(32);
        Guid blobId = Guid.NewGuid();
        string blobPath = Path.Combine(_tempDir, blobId.ToString("N") + ".fvb");
        string walPath = blobPath + ".wal";

        using (var store = ChunkedFileStore.CreateNew(blobPath, blobId, contentRootKey))
        {
            store.Write(0, Encoding.UTF8.GetBytes("Extended content"), deferWalCleanup: true);
            Assert.True(File.Exists(walPath));
        }

        using (var pass1 = ChunkedFileStore.OpenExisting(blobPath, blobId, contentRootKey, expectedManifestLength: null, keepWalOnRecovery: true))
        {
            Assert.Equal(16, pass1.LogicalLength);
            Assert.True(File.Exists(walPath));
        }

        using (var pass2 = ChunkedFileStore.OpenExisting(blobPath, blobId, contentRootKey, expectedManifestLength: null, keepWalOnRecovery: true))
        {
            Assert.Equal(16, pass2.LogicalLength);
            Assert.True(File.Exists(walPath));
            pass2.CompletePendingWalCleanup();
            Assert.False(File.Exists(walPath));
        }
    }

    [Fact]
    public void TryNormalizePath_RejectsDotAndDotDotTraversalSegments()
    {
        Assert.True(EncryptedVaultFileSystem.TryNormalizePath(@"\Docs\Report.pdf", out string norm));
        Assert.Equal(@"\Docs\Report.pdf", norm);
        Assert.False(EncryptedVaultFileSystem.TryNormalizePath(@"\..\outside.txt", out _));
        Assert.False(EncryptedVaultFileSystem.TryNormalizePath(@"\Docs\..\secret.txt", out _));
        Assert.False(EncryptedVaultFileSystem.TryNormalizePath(@"\.\file.txt", out _));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}

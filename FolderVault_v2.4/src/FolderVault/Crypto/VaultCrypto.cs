using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Konscious.Security.Cryptography;
using FolderVault.Models;

namespace FolderVault.Crypto;

public sealed class ManifestRecoveryRequiredException : CryptographicException
{
    public string ManifestPath { get; }
    public string BackupPath { get; }
    public DateTime BackupLastWriteUtc { get; }

    public ManifestRecoveryRequiredException(
        string manifestPath,
        string backupPath,
        DateTime backupLastWriteUtc,
        Exception innerException)
        : base(
            $"Vault index '{Path.GetFileName(manifestPath)}' failed verification ({innerException.Message}), " +
            $"and an older backup from {backupLastWriteUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} exists.",
            innerException)
    {
        ManifestPath = manifestPath;
        BackupPath = backupPath;
        BackupLastWriteUtc = backupLastWriteUtc;
    }
}

/// <summary>
/// Hardened v2.1 cryptographic engine:
/// - Strict KDF parameter bounds enforcement before calling Argon2id (blocks OOM/CPU DoS via tampered vault.meta)
/// - AES-256-GCM Master Key AAD binds FormatVersion, VaultId, KDF params, and OriginalFolderPath
/// - HKDF-SHA256 subkey isolation: ManifestKey, ContentRootKey, FileKey, HeaderMacKey
/// - Atomic flushed manifest persistence with manifest.enc.bak fallback
/// </summary>
public static class VaultCrypto
{
    public const int KeySizeBytes = 32;
    public const int SaltSizeBytes = 32;
    public const int NonceSizeBytes = 12;
    public const int TagSizeBytes = 16;

    // Safe Argon2id parameter bounds to prevent DoS via tampered vault.meta
    public const int MinKdfMemoryKiB = 16384;   // 16 MiB
    public const int MaxKdfMemoryKiB = 524288;  // 512 MiB
    public const int MinKdfIterations = 2;
    public const int MaxKdfIterations = 20;
    public const int MinKdfParallelism = 1;
    public const int MaxKdfParallelism = 16;

    private static readonly byte[] ManifestKeyInfo = Encoding.UTF8.GetBytes("FolderVault-v2-ManifestKey");
    private static readonly byte[] ContentRootKeyInfo = Encoding.UTF8.GetBytes("FolderVault-v2-ContentRootKey");
    private static readonly byte[] FileKeyInfo = Encoding.UTF8.GetBytes("FolderVault-v2-FileKey");
    private static readonly byte[] HeaderMacKeyInfo = Encoding.UTF8.GetBytes("FolderVault-v2-HeaderMacKey");
    private static readonly byte[] ManifestMagic = Encoding.ASCII.GetBytes("FVM2");

    public static void ValidateKdfParameters(VaultMetadata metadata)
    {
        if (metadata.KdfMemoryKiB < MinKdfMemoryKiB || metadata.KdfMemoryKiB > MaxKdfMemoryKiB)
            throw new CryptographicException($"Unsafe KdfMemoryKiB ({metadata.KdfMemoryKiB}): must be between {MinKdfMemoryKiB} and {MaxKdfMemoryKiB}.");
        if (metadata.KdfIterations < MinKdfIterations || metadata.KdfIterations > MaxKdfIterations)
            throw new CryptographicException($"Unsafe KdfIterations ({metadata.KdfIterations}): must be between {MinKdfIterations} and {MaxKdfIterations}.");
        if (metadata.KdfParallelism < MinKdfParallelism || metadata.KdfParallelism > MaxKdfParallelism)
            throw new CryptographicException($"Unsafe KdfParallelism ({metadata.KdfParallelism}): must be between {MinKdfParallelism} and {MaxKdfParallelism}.");
    }

    public static byte[] DeriveKek(byte[] passwordUtf8, byte[] salt, int memoryKiB = 65536, int iterations = 3, int parallelism = 4)
    {
        if (passwordUtf8 == null || passwordUtf8.Length == 0)
            throw new ArgumentException("Password cannot be empty.", nameof(passwordUtf8));
        if (salt.Length < 16)
            throw new ArgumentException("Salt must be at least 16 bytes.", nameof(salt));
        if (memoryKiB < MinKdfMemoryKiB || memoryKiB > MaxKdfMemoryKiB ||
            iterations < MinKdfIterations || iterations > MaxKdfIterations ||
            parallelism < MinKdfParallelism || parallelism > MaxKdfParallelism)
            throw new CryptographicException("Argon2id parameters are outside safe bounds.");

        byte[] copy = new byte[passwordUtf8.Length];
        Buffer.BlockCopy(passwordUtf8, 0, copy, 0, passwordUtf8.Length);
        try
        {
            using var argon2 = new Argon2id(copy)
            {
                Salt = salt,
                DegreeOfParallelism = parallelism,
                Iterations = iterations,
                MemorySize = memoryKiB
            };
            return argon2.GetBytes(KeySizeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    public static byte[] CreateWrappedMasterKey(SecureString password, VaultMetadata metadata)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { return CreateWrappedMasterKey(pwBytes, metadata); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public static byte[] CreateWrappedMasterKey(byte[] passwordUtf8, VaultMetadata metadata)
    {
        byte[] masterKey = RandomNumberGenerator.GetBytes(KeySizeBytes);
        WrapMasterKey(passwordUtf8, masterKey, metadata);
        return masterKey;
    }

    public static void WrapMasterKey(SecureString password, byte[] masterKey, VaultMetadata metadata)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { WrapMasterKey(pwBytes, masterKey, metadata); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public static void WrapMasterKey(byte[] passwordUtf8, byte[] masterKey, VaultMetadata metadata)
    {
        if (masterKey.Length != KeySizeBytes)
            throw new ArgumentException("Master key must be 32 bytes.", nameof(masterKey));
        ValidateKdfParameters(metadata);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] ciphertext = new byte[KeySizeBytes];
        byte[] tag = new byte[TagSizeBytes];
        byte[] aad = BuildMasterKeyAad(metadata);

        byte[] kek = DeriveKek(passwordUtf8, salt, metadata.KdfMemoryKiB, metadata.KdfIterations, metadata.KdfParallelism);
        try
        {
            using var aes = new AesGcm(kek, TagSizeBytes);
            aes.Encrypt(nonce, masterKey, ciphertext, tag, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }

        metadata.SaltBase64 = Convert.ToBase64String(salt);
        metadata.WrapNonceBase64 = Convert.ToBase64String(nonce);
        metadata.WrappedMasterKeyBase64 = Convert.ToBase64String(ciphertext);
        metadata.WrapTagBase64 = Convert.ToBase64String(tag);
        metadata.LastPasswordChangeUtc = DateTime.UtcNow;
    }

    public static byte[]? TryUnwrapMasterKey(SecureString password, VaultMetadata metadata)
    {
        byte[] pwBytes = MemoryHardening.SecureStringToUtf8Bytes(password);
        try { return TryUnwrapMasterKey(pwBytes, metadata); }
        finally { CryptographicOperations.ZeroMemory(pwBytes); }
    }

    public static byte[]? TryUnwrapMasterKey(byte[] passwordUtf8, VaultMetadata metadata)
    {
        if (passwordUtf8 == null || passwordUtf8.Length == 0)
            return null;

        // Enforce strict KDF bounds BEFORE running Argon2id
        ValidateKdfParameters(metadata);

        byte[] salt = Convert.FromBase64String(metadata.SaltBase64);
        byte[] nonce = Convert.FromBase64String(metadata.WrapNonceBase64);
        byte[] ciphertext = Convert.FromBase64String(metadata.WrappedMasterKeyBase64);
        byte[] tag = Convert.FromBase64String(metadata.WrapTagBase64);
        byte[] aad = BuildMasterKeyAad(metadata);

        byte[] kek = DeriveKek(passwordUtf8, salt, metadata.KdfMemoryKiB, metadata.KdfIterations, metadata.KdfParallelism);
        byte[] masterKey = new byte[KeySizeBytes];
        try
        {
            using var aes = new AesGcm(kek, TagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, masterKey, aad);
            return masterKey;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(masterKey);
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public static byte[] DeriveManifestKey(byte[] masterKey, string vaultId)
        => HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, KeySizeBytes, Encoding.UTF8.GetBytes(vaultId), ManifestKeyInfo);

    public static byte[] DeriveContentRootKey(byte[] masterKey, string vaultId)
        => HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, KeySizeBytes, Encoding.UTF8.GetBytes(vaultId), ContentRootKeyInfo);

    public static byte[] DeriveFileKey(byte[] contentRootKey, Guid blobId)
        => HKDF.DeriveKey(HashAlgorithmName.SHA256, contentRootKey, KeySizeBytes, blobId.ToByteArray(), FileKeyInfo);

    public static byte[] DeriveHeaderMacKey(byte[] fileKey, Guid blobId)
        => HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, KeySizeBytes, blobId.ToByteArray(), HeaderMacKeyInfo);

    public static void SaveEncryptedManifest(string manifestPath, VaultManifest manifest, byte[] manifestKey, string vaultId)
    {
        manifest.Revision++;
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(manifest);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSizeBytes];
        byte[] aad = BuildManifestAad(vaultId);

        try
        {
            using var aes = new AesGcm(manifestKey, TagSizeBytes);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);

            string tempPath = manifestPath + ".tmp";
            string backupPath = manifestPath + ".bak";

            using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(ManifestMagic);
                fs.Write(nonce);
                fs.Write(tag);
                fs.Write(ciphertext);
                fs.Flush(flushToDisk: true);
            }

            if (File.Exists(manifestPath))
                File.Copy(manifestPath, backupPath, overwrite: true);

            File.Move(tempPath, manifestPath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static VaultManifest LoadEncryptedManifest(string manifestPath, byte[] manifestKey, string vaultId)
    {
        try
        {
            return LoadManifestFileInternal(manifestPath, manifestKey, vaultId);
        }
        catch (Exception primaryEx)
        {
            string backupPath = manifestPath + ".bak";
            if (File.Exists(backupPath))
            {
                DateTime backupLastWriteUtc = File.GetLastWriteTimeUtc(backupPath);
                throw new ManifestRecoveryRequiredException(manifestPath, backupPath, backupLastWriteUtc, primaryEx);
            }
            throw new CryptographicException($"Failed to authenticate manifest: {primaryEx.Message}", primaryEx);
        }
    }

    /// <summary>
    /// Loads manifest.enc.bak ONLY after explicit user confirmation, preserving the damaged
    /// manifest.enc as manifest.enc.damaged-&lt;timestamp&gt;.
    /// </summary>
    public static VaultManifest RecoverManifestFromBackup(string manifestPath, byte[] manifestKey, string vaultId)
    {
        string backupPath = manifestPath + ".bak";
        if (!File.Exists(backupPath))
            throw new FileNotFoundException("Backup manifest file does not exist.", backupPath);

        var recovered = LoadManifestFileInternal(backupPath, manifestKey, vaultId);

        if (File.Exists(manifestPath))
        {
            string damagedPath = manifestPath + $".damaged-{DateTime.UtcNow:yyyyMMddHHmmssfff}";
            if (File.Exists(damagedPath))
                damagedPath = manifestPath + $".damaged-{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid():N}";
            File.Move(manifestPath, damagedPath, overwrite: false);
        }

        string tempPath = manifestPath + ".tmp";
        byte[] backupBytes = File.ReadAllBytes(backupPath);
        using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(backupBytes, 0, backupBytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tempPath, manifestPath, overwrite: true);
        return recovered;
    }

    private static VaultManifest LoadManifestFileInternal(string path, byte[] manifestKey, string vaultId)
    {
        byte[] raw = File.ReadAllBytes(path);
        int headerSize = ManifestMagic.Length + NonceSizeBytes + TagSizeBytes;
        if (raw.Length < headerSize)
            throw new CryptographicException("Manifest file is truncated or corrupted.");
        if (!raw.AsSpan(0, 4).SequenceEqual(ManifestMagic))
            throw new CryptographicException("Invalid manifest header magic.");

        ReadOnlySpan<byte> nonce = raw.AsSpan(4, NonceSizeBytes);
        ReadOnlySpan<byte> tag = raw.AsSpan(4 + NonceSizeBytes, TagSizeBytes);
        ReadOnlySpan<byte> ciphertext = raw.AsSpan(headerSize);
        byte[] plaintext = new byte[ciphertext.Length];
        byte[] aad = BuildManifestAad(vaultId);

        try
        {
            using var aes = new AesGcm(manifestKey, TagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);

            var manifest = JsonSerializer.Deserialize<VaultManifest>(plaintext)
                           ?? throw new CryptographicException("Failed to deserialize manifest.");
            manifest.Entries = new Dictionary<string, VaultEntry>(manifest.Entries, StringComparer.OrdinalIgnoreCase);
            return manifest;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Binds FormatVersion, VaultId, all Argon2id parameters, and OriginalFolderPath into AES-256-GCM AAD
    /// so tampering with vault.meta fails authentication.
    /// </summary>
    private static byte[] BuildMasterKeyAad(VaultMetadata metadata)
    {
        string normalizedPath = (metadata.OriginalFolderPath ?? string.Empty).TrimEnd('\\').ToUpperInvariant();
        return Encoding.UTF8.GetBytes(
            $"FolderVault:MK:v{metadata.FormatVersion}:{metadata.VaultId}:" +
            $"m={metadata.KdfMemoryKiB}:t={metadata.KdfIterations}:p={metadata.KdfParallelism}:" +
            $"path={normalizedPath}");
    }

    private static byte[] BuildManifestAad(string vaultId)
        => Encoding.UTF8.GetBytes($"FolderVault:Manifest:v2:{vaultId}");
}

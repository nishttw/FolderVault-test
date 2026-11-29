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
    public const int LegacyFormatVersion = 2;
    public const int AuthenticatedFormatVersion = 3;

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
    private static readonly byte[] MetaMacKeyInfo = Encoding.UTF8.GetBytes("FolderVault:v2:META-MAC");
    private static readonly byte[] ManifestMagic = Encoding.ASCII.GetBytes("FVM2");
    private static readonly string MetadataMacPlaceholder = new string('A', 43) + "=";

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

    public static byte[] DeriveMetaMacKey(byte[] masterKey, string vaultId)
        => HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, KeySizeBytes, Encoding.UTF8.GetBytes(vaultId), MetaMacKeyInfo);

    public static VaultMetadata ParseVaultMetadataStrict(byte[] rawBytes)
    {
        ParseVaultMetadataStrict(rawBytes, out VaultMetadata metadata, out _, out _);
        return metadata;
    }

    /// <summary>
    /// Strictly parses vault.meta bytes without allowing trailing data, comments, unknown fields,
    /// duplicate fields, or non-canonical Base64 values, and returns the exact byte range of
    /// MetadataMacBase64's string value for full-file HMAC authentication.
    /// </summary>
    public static void ParseVaultMetadataStrict(
        byte[] rawBytes,
        out VaultMetadata metadata,
        out int macValueStart,
        out int macValueLength)
        => ParseVaultMetadataStrictCore(
            rawBytes,
            allowMissingAuthenticatedMac: false,
            out metadata,
            out macValueStart,
            out macValueLength);

    public static bool IsMissingMacForAuthenticatedVersion(byte[]? rawBytes)
    {
        if (rawBytes == null || rawBytes.Length == 0)
            return false;

        try
        {
            ParseVaultMetadataStrictCore(
                rawBytes,
                allowMissingAuthenticatedMac: true,
                out VaultMetadata meta,
                out int macStart,
                out _);
            return meta.FormatVersion >= AuthenticatedFormatVersion &&
                   (macStart < 0 || string.IsNullOrEmpty(meta.MetadataMacBase64));
        }
        catch
        {
            return false;
        }
    }

    private static void ParseVaultMetadataStrictCore(
        byte[] rawBytes,
        bool allowMissingAuthenticatedMac,
        out VaultMetadata metadata,
        out int macValueStart,
        out int macValueLength)
    {
        if (rawBytes == null || rawBytes.Length == 0)
            throw new CryptographicException("Vault metadata is damaged or tampered: empty file.");
        if (rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF)
            throw new CryptographicException("Vault metadata is damaged or tampered: unexpected UTF-8 BOM.");

        var meta = new VaultMetadata();
        var seenExact = new HashSet<string>(StringComparer.Ordinal);
        var seenIgnoreCase = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        macValueStart = -1;
        macValueLength = 0;

        try
        {
            var reader = new Utf8JsonReader(rawBytes, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow
            });

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                throw new CryptographicException("Vault metadata is damaged or tampered: root JSON object expected.");

            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndObject)
                    break;

                if (reader.TokenType != JsonTokenType.PropertyName)
                    throw new CryptographicException("Vault metadata is damaged or tampered: property name expected.");

                string propName = reader.GetString()
                    ?? throw new CryptographicException("Vault metadata is damaged or tampered: null property name.");

                if (!seenExact.Add(propName) || !seenIgnoreCase.Add(propName))
                    throw new CryptographicException($"Vault metadata is damaged or tampered: duplicate field '{propName}'.");

                if (!reader.Read())
                    throw new CryptographicException($"Vault metadata is damaged or tampered: missing value for '{propName}'.");

                switch (propName)
                {
                    case nameof(VaultMetadata.FormatVersion):
                        if (reader.TokenType != JsonTokenType.Number || !reader.TryGetInt32(out int fv) || fv < 2 || fv > 3)
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid FormatVersion.");
                        meta.FormatVersion = fv;
                        break;

                    case nameof(VaultMetadata.VaultId):
                        meta.VaultId = ReadRequiredString(ref reader, propName);
                        break;

                    case nameof(VaultMetadata.DisplayName):
                        meta.DisplayName = ReadNonNullString(ref reader, propName);
                        break;

                    case nameof(VaultMetadata.OriginalFolderPath):
                        meta.OriginalFolderPath = ReadRequiredString(ref reader, propName);
                        break;

                    case nameof(VaultMetadata.CreatedUtc):
                        if (reader.TokenType != JsonTokenType.String || !reader.TryGetDateTime(out DateTime created))
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid CreatedUtc.");
                        meta.CreatedUtc = created.ToUniversalTime();
                        break;

                    case nameof(VaultMetadata.LastPasswordChangeUtc):
                        if (reader.TokenType != JsonTokenType.String || !reader.TryGetDateTime(out DateTime pwChanged))
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid LastPasswordChangeUtc.");
                        meta.LastPasswordChangeUtc = pwChanged.ToUniversalTime();
                        break;

                    case nameof(VaultMetadata.KdfAlgorithm):
                        string alg = ReadRequiredString(ref reader, propName);
                        if (!string.Equals(alg, "Argon2id", StringComparison.Ordinal))
                            throw new CryptographicException("Vault metadata is damaged or tampered: unsupported KdfAlgorithm.");
                        meta.KdfAlgorithm = alg;
                        break;

                    case nameof(VaultMetadata.KdfMemoryKiB):
                        if (reader.TokenType != JsonTokenType.Number || !reader.TryGetInt32(out int mem))
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid KdfMemoryKiB.");
                        meta.KdfMemoryKiB = mem;
                        break;

                    case nameof(VaultMetadata.KdfIterations):
                        if (reader.TokenType != JsonTokenType.Number || !reader.TryGetInt32(out int iter))
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid KdfIterations.");
                        meta.KdfIterations = iter;
                        break;

                    case nameof(VaultMetadata.KdfParallelism):
                        if (reader.TokenType != JsonTokenType.Number || !reader.TryGetInt32(out int par))
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid KdfParallelism.");
                        meta.KdfParallelism = par;
                        break;

                    case nameof(VaultMetadata.SaltBase64):
                        string saltB64 = ReadRequiredString(ref reader, propName);
                        DecodeCanonicalBase64(saltB64, SaltSizeBytes, propName);
                        meta.SaltBase64 = saltB64;
                        break;

                    case nameof(VaultMetadata.WrapNonceBase64):
                        string nonceB64 = ReadRequiredString(ref reader, propName);
                        DecodeCanonicalBase64(nonceB64, NonceSizeBytes, propName);
                        meta.WrapNonceBase64 = nonceB64;
                        break;

                    case nameof(VaultMetadata.WrappedMasterKeyBase64):
                        string wrappedB64 = ReadRequiredString(ref reader, propName);
                        DecodeCanonicalBase64(wrappedB64, KeySizeBytes, propName);
                        meta.WrappedMasterKeyBase64 = wrappedB64;
                        break;

                    case nameof(VaultMetadata.WrapTagBase64):
                        string tagB64 = ReadRequiredString(ref reader, propName);
                        DecodeCanonicalBase64(tagB64, TagSizeBytes, propName);
                        meta.WrapTagBase64 = tagB64;
                        break;

                    case nameof(VaultMetadata.MetadataMacBase64):
                        if (reader.TokenType != JsonTokenType.String || reader.ValueIsEscaped)
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid MetadataMacBase64 encoding.");
                        string macB64 = reader.GetString() ?? string.Empty;
                        DecodeCanonicalBase64(macB64, KeySizeBytes, propName);
                        int valStart = checked((int)reader.TokenStartIndex + 1);
                        int valLen = reader.ValueSpan.Length;
                        if (valStart <= 0 || valStart + valLen >= rawBytes.Length ||
                            rawBytes[valStart - 1] != (byte)'"' || rawBytes[valStart + valLen] != (byte)'"' ||
                            !reader.ValueSpan.SequenceEqual(rawBytes.AsSpan(valStart, valLen)))
                        {
                            throw new CryptographicException("Vault metadata is damaged or tampered: invalid MetadataMacBase64 slice.");
                        }
                        macValueStart = valStart;
                        macValueLength = valLen;
                        meta.MetadataMacBase64 = macB64;
                        break;

                    default:
                        throw new CryptographicException($"Vault metadata is damaged or tampered: unexpected field '{propName}'.");
                }
            }

            if (reader.Read())
                throw new CryptographicException("Vault metadata is damaged or tampered: trailing content after JSON object.");
        }
        catch (JsonException ex)
        {
            throw new CryptographicException($"Vault metadata is damaged or tampered: invalid JSON ({ex.Message}).", ex);
        }

        string[] requiredFields =
        {
            nameof(VaultMetadata.FormatVersion),
            nameof(VaultMetadata.VaultId),
            nameof(VaultMetadata.DisplayName),
            nameof(VaultMetadata.OriginalFolderPath),
            nameof(VaultMetadata.CreatedUtc),
            nameof(VaultMetadata.LastPasswordChangeUtc),
            nameof(VaultMetadata.KdfAlgorithm),
            nameof(VaultMetadata.KdfMemoryKiB),
            nameof(VaultMetadata.KdfIterations),
            nameof(VaultMetadata.KdfParallelism),
            nameof(VaultMetadata.SaltBase64),
            nameof(VaultMetadata.WrapNonceBase64),
            nameof(VaultMetadata.WrappedMasterKeyBase64),
            nameof(VaultMetadata.WrapTagBase64)
        };
        foreach (string req in requiredFields)
        {
            if (!seenExact.Contains(req))
                throw new CryptographicException($"Vault metadata is damaged or tampered: missing required field '{req}'.");
        }

        ValidateKdfParameters(meta);
        if (!allowMissingAuthenticatedMac &&
            meta.FormatVersion >= AuthenticatedFormatVersion &&
            (macValueStart < 0 || string.IsNullOrEmpty(meta.MetadataMacBase64)))
        {
            throw new CryptographicException(
                $"Vault metadata is damaged or tampered: FormatVersion {meta.FormatVersion} requires MetadataMacBase64.");
        }
        metadata = meta;
    }

    public static bool RequiresUpgradedMetadata(VaultManifest manifest)
        => manifest.MetadataMacRequired || manifest.MinMetadataFormatVersion >= AuthenticatedFormatVersion;

    public static void EnforceMetadataPolicy(VaultMetadata metadata, VaultManifest manifest)
    {
        if (RequiresUpgradedMetadata(manifest) &&
            (metadata.FormatVersion < AuthenticatedFormatVersion || string.IsNullOrEmpty(metadata.MetadataMacBase64)))
        {
            throw new CryptographicException(
                $"Vault metadata is damaged or tampered: manifest requires FormatVersion {AuthenticatedFormatVersion} with MetadataMacBase64.");
        }
    }

    public static VaultManifest LoadEncryptedManifestExactFile(string filePath, byte[] manifestKey, string vaultId)
        => LoadManifestFileInternal(filePath, manifestKey, vaultId);

    public static byte[] SerializeAuthenticatedMetadata(
        VaultMetadata metadata,
        byte[] masterKey,
        JsonSerializerOptions? jsonOpts = null)
    {
        if (masterKey == null || masterKey.Length != KeySizeBytes)
            throw new ArgumentException("Master key must be 32 bytes.", nameof(masterKey));

        metadata.MetadataMacBase64 = MetadataMacPlaceholder;
        byte[] raw = JsonSerializer.SerializeToUtf8Bytes(metadata, jsonOpts);
        ParseVaultMetadataStrict(raw, out _, out int macStart, out int macLen);

        byte[] macInput = (byte[])raw.Clone();
        byte[] macKey = DeriveMetaMacKey(masterKey, metadata.VaultId);
        try
        {
            Array.Clear(macInput, macStart, macLen);
            byte[] mac = HMACSHA256.HashData(macKey, macInput);
            string macB64 = Convert.ToBase64String(mac);
            byte[] macAscii = Encoding.ASCII.GetBytes(macB64);
            if (macAscii.Length != macLen)
                throw new InvalidOperationException("Unexpected MetadataMacBase64 length.");
            macAscii.CopyTo(raw.AsSpan(macStart, macLen));
            metadata.MetadataMacBase64 = macB64;
            return raw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(macInput);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    public static byte[]? TryUnwrapAndAuthenticateMetadata(
        byte[] passwordUtf8,
        byte[] rawMetaBytes,
        out VaultMetadata metadata,
        out bool needsLegacyMacUpgrade)
    {
        ParseVaultMetadataStrict(rawMetaBytes, out metadata, out int macStart, out int macLen);
        byte[]? masterKey = TryUnwrapMasterKey(passwordUtf8, metadata);
        if (masterKey == null)
        {
            needsLegacyMacUpgrade = false;
            return null;
        }

        if (macStart < 0 || metadata.MetadataMacBase64 == null)
        {
            if (metadata.FormatVersion >= AuthenticatedFormatVersion)
            {
                CryptographicOperations.ZeroMemory(masterKey);
                throw new CryptographicException(
                    $"Vault metadata is damaged or tampered (missing MAC for FormatVersion {metadata.FormatVersion}).");
            }

            needsLegacyMacUpgrade = true;
            return masterKey;
        }

        byte[] macInput = (byte[])rawMetaBytes.Clone();
        byte[] macKey = DeriveMetaMacKey(masterKey, metadata.VaultId);
        try
        {
            Array.Clear(macInput, macStart, macLen);
            byte[] expectedMac = HMACSHA256.HashData(macKey, macInput);
            byte[] actualMac = Convert.FromBase64String(metadata.MetadataMacBase64);
            if (!CryptographicOperations.FixedTimeEquals(expectedMac, actualMac))
            {
                CryptographicOperations.ZeroMemory(masterKey);
                throw new CryptographicException("Vault metadata is damaged or tampered (MAC verification failed).");
            }
            needsLegacyMacUpgrade = metadata.FormatVersion < AuthenticatedFormatVersion;
            return masterKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(macInput);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static string ReadRequiredString(ref Utf8JsonReader reader, string propName)
    {
        if (reader.TokenType != JsonTokenType.String)
            throw new CryptographicException($"Vault metadata is damaged or tampered: string expected for '{propName}'.");
        string? s = reader.GetString();
        if (string.IsNullOrWhiteSpace(s))
            throw new CryptographicException($"Vault metadata is damaged or tampered: empty '{propName}'.");
        return s;
    }

    private static string ReadNonNullString(ref Utf8JsonReader reader, string propName)
    {
        if (reader.TokenType != JsonTokenType.String)
            throw new CryptographicException($"Vault metadata is damaged or tampered: string expected for '{propName}'.");
        return reader.GetString() ?? string.Empty;
    }

    private static byte[] DecodeCanonicalBase64(string? value, int expectedDecodedLength, string fieldName)
    {
        if (string.IsNullOrEmpty(value))
            throw new CryptographicException($"Vault metadata is damaged or tampered: missing '{fieldName}'.");
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
            if (!ok)
                throw new CryptographicException($"Vault metadata is damaged or tampered: non-canonical base64 character in '{fieldName}'.");
        }
        byte[] decoded;
        try { decoded = Convert.FromBase64String(value); }
        catch (FormatException ex) { throw new CryptographicException($"Vault metadata is damaged or tampered: invalid base64 in '{fieldName}'.", ex); }

        if (decoded.Length != expectedDecodedLength || !string.Equals(Convert.ToBase64String(decoded), value, StringComparison.Ordinal))
            throw new CryptographicException($"Vault metadata is damaged or tampered: non-canonical base64 padding or length in '{fieldName}'.");

        return decoded;
    }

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

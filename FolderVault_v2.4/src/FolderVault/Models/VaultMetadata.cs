namespace FolderVault.Models;

/// <summary>
/// Non-secret vault metadata stored in vault.meta (with atomic flush + vault.meta.bak backup).
/// Never stores plaintext passwords or raw password hashes.
/// </summary>
public sealed class VaultMetadata
{
    public int FormatVersion { get; set; } = 2;
    public string VaultId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string OriginalFolderPath { get; set; } = string.Empty;
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastPasswordChangeUtc { get; set; } = DateTime.UtcNow;

    // Argon2id KDF parameters
    public string KdfAlgorithm { get; set; } = "Argon2id";
    public int KdfMemoryKiB { get; set; } = 65536; // 64 MiB
    public int KdfIterations { get; set; } = 3;
    public int KdfParallelism { get; set; } = 4;
    public string SaltBase64 { get; set; } = string.Empty; // 32 bytes CSPRNG

    // AES-256-GCM wrapped 32-byte Master Key
    public string WrapNonceBase64 { get; set; } = string.Empty;       // 12 bytes
    public string WrappedMasterKeyBase64 { get; set; } = string.Empty; // 32 bytes
    public string WrapTagBase64 { get; set; } = string.Empty;         // 16 bytes

    // HMAC-SHA256 authenticating the exact serialized vault.meta file bytes (excluding this field value)
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? MetadataMacBase64 { get; set; }
}

/// <summary>
/// Tiny non-secret launcher file placed at "<FolderPath>.fvault" while the folder is locked.
/// Contains zero secrets and zero user file contents.
/// </summary>
public sealed class VaultStubPointer
{
    public int StubVersion { get; set; } = 2;
    public string VaultId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string OriginalFolderPath { get; set; } = string.Empty;
}

public sealed class AppSettings
{
    /// <summary>
    /// Auto-lock timeout in minutes. 0 = disabled.
    /// Auto-lock will NOT force-lock a folder that has open file handles.
    /// </summary>
    public int AutoLockMinutes { get; set; } = 10;

    /// <summary>
    /// Best-effort random overwrite before deleting source files on initial protection.
    /// Effective on mechanical HDDs only; does NOT guarantee erasure on SSDs.
    /// </summary>
    public bool BestEffortOverwriteOnHdd { get; set; } = true;

    public List<string> RegisteredVaultIds { get; set; } = new();
}

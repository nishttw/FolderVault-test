namespace FolderVault.Models;

public enum ProtectionTransactionPhase
{
    Encrypting = 0,
    Verified = 1,
    RenamedToStage = 2,
    LauncherWritten = 3,
    SettingsCommitted = 4,
    Completed = 5
}

public enum PendingRecoveryKind
{
    /// <summary>
    /// Protection committed settings.json, but staged plaintext folder still exists.
    /// Requires user password + FULL cryptographic verification (vault.meta, AES-GCM manifest.enc,
    /// every FVB2 header HMAC, logical length, and every AES-GCM chunk) before staged plaintext may be deleted.
    /// </summary>
    PendingPostCommitVerification,

    /// <summary>
    /// A .ptxn.json transaction journal was truncated or malformed.
    /// The corrupted journal is preserved in RecoveryQuarantine\ and any matching .fv_pending_delete_*
    /// directory is NEVER auto-deleted.
    /// </summary>
    CorruptedTransactionJournal,

    /// <summary>
    /// Startup recovery hit an error (such as an in-use file blocking Directory.Move).
    /// The transaction journal and all files were preserved untouched.
    /// </summary>
    FailedStartupRecovery
}

public sealed class ProtectionTransactionRecord
{
    public int SchemaVersion { get; set; } = 1;
    public string VaultId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string OriginalFolderPath { get; set; } = string.Empty;
    public string StagedDeletePath { get; set; } = string.Empty;
    public string StubPath { get; set; } = string.Empty;
    public string VaultStoreDir { get; set; } = string.Empty;
    public ProtectionTransactionPhase Phase { get; set; } = ProtectionTransactionPhase.Encrypting;
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Structured recovery item surfaced to the user/caller when startup recovery cannot safely
/// perform destructive cleanup without explicit password verification or user decision (v2.4).
/// </summary>
public sealed class PendingRecoveryItem
{
    public required PendingRecoveryKind Kind { get; init; }
    public string VaultId { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string OriginalFolderPath { get; init; } = string.Empty;
    public string StagedDeletePath { get; init; } = string.Empty;
    public string StubPath { get; init; } = string.Empty;
    public string VaultStoreDir { get; init; } = string.Empty;
    public string TransactionFilePath { get; init; } = string.Empty;
    public string QuarantinedJournalPath { get; init; } = string.Empty;

    public bool OriginalFolderExists { get; init; }
    public bool StagedDeleteExists { get; init; }
    public bool LauncherExists { get; init; }
    public bool VaultStoreExists { get; init; }

    public string ErrorMessage { get; init; } = string.Empty;
    public string WarningMessage { get; init; } = string.Empty;
}

public sealed class SimulatedPowerLossException : Exception
{
    public ProtectionTransactionPhase Phase { get; }
    public SimulatedPowerLossException(ProtectionTransactionPhase phase)
        : base($"Simulated power loss immediately after phase {phase}.")
    {
        Phase = phase;
    }
}

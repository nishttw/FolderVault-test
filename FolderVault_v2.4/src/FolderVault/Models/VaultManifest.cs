namespace FolderVault.Models;

public sealed class VaultManifest
{
    public int ManifestVersion { get; set; } = 2;
    public long Revision { get; set; } = 1;
    public ulong NextFileIndex { get; set; } = 2; // 1 is reserved for root "\"
    public bool MetadataMacRequired { get; set; }
    public int MinMetadataFormatVersion { get; set; } = 2;
    public string GroupJournalEpoch { get; set; } = string.Empty;
    public long GroupJournalLastCheckpointedSeq { get; set; }
    public long GroupJournalNextSeq { get; set; } = 1;
    public Dictionary<string, VaultEntry> Entries { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public ulong AllocateFileIndex() => NextFileIndex++;
}

public sealed class VaultEntry
{
    public string VirtualPath { get; set; } = "\\";
    public bool IsDirectory { get; set; }
    public Guid BlobId { get; set; }
    public ulong FileIndex { get; set; }
    public long PlaintextSize { get; set; }
    public uint FileAttributes { get; set; }
    public long CreationTimeUtcFileTime { get; set; }
    public long LastAccessTimeUtcFileTime { get; set; }
    public long LastWriteTimeUtcFileTime { get; set; }
    public long ChangeTimeUtcFileTime { get; set; }
}

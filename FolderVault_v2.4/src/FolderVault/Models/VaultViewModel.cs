using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace FolderVault.Models;

public sealed class VaultViewModel : INotifyPropertyChanged
{
    private bool _isUnlocked;
    private string _statusText = "Locked";
    private string _originalFolderPath = string.Empty;
    private DateTime? _unlockedAtUtc;
    private string? _conflictWarning;

    public string VaultId { get; init; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string VaultStoreDirectory { get; init; } = string.Empty;
    public DateTime CreatedUtc { get; init; }

    public string OriginalFolderPath
    {
        get => _originalFolderPath;
        set
        {
            if (_originalFolderPath == value) return;
            _originalFolderPath = value;
            OnPropertyChanged();
        }
    }

    public bool IsUnlocked
    {
        get => _isUnlocked;
        set
        {
            if (_isUnlocked == value) return;
            _isUnlocked = value;
            StatusText = value ? "Unlocked" : "Locked";
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsLocked));
        }
    }

    public bool IsLocked => !IsUnlocked;

    public string StatusText
    {
        get => _statusText;
        private set
        {
            if (_statusText == value) return;
            _statusText = value;
            OnPropertyChanged();
        }
    }

    public DateTime? UnlockedAtUtc
    {
        get => _unlockedAtUtc;
        set
        {
            _unlockedAtUtc = value;
            OnPropertyChanged();
        }
    }

    public string? ConflictWarning
    {
        get => _conflictWarning;
        set
        {
            if (_conflictWarning == value) return;
            _conflictWarning = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(HasConflictWarning));
        }
    }

    public bool HasConflictWarning => !string.IsNullOrEmpty(ConflictWarning);

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}

public sealed class ArchivedVaultItem
{
    public string ArchiveDirectoryName { get; init; } = string.Empty;
    public string ArchivePath { get; init; } = string.Empty;
    public string VaultId { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string OriginalFolderPath { get; init; } = string.Empty;
    public bool HasValidMetadata { get; init; }

    public string SubtitleText => HasValidMetadata
        ? $"{OriginalFolderPath} ({ArchiveDirectoryName})"
        : $"No valid vault.meta ({ArchiveDirectoryName})";
}

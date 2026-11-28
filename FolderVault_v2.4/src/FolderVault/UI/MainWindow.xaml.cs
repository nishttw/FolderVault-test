using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using FolderVault.Crypto;
using FolderVault.FileSystem;
using FolderVault.Models;
using FolderVault.Services;
using WinForms = System.Windows.Forms;

namespace FolderVault.UI;

public partial class MainWindow : Window
{
    private readonly VaultManager _vaultManager;
    private bool _isInitializingCombo = true;

    public MainWindow(VaultManager vaultManager)
    {
        InitializeComponent();
        DarkTitleBarHelper.ApplyDarkTitleBar(this);

        _vaultManager = vaultManager;
        VaultListView.ItemsSource = _vaultManager.Vaults;
        _vaultManager.Vaults.CollectionChanged += Vaults_CollectionChanged;
        ArchivesListView.ItemsSource = _vaultManager.ArchivedVaults;
        _vaultManager.ArchivedVaults.CollectionChanged += (_, _) => UpdateArchivesState();
        _vaultManager.StatusMessage += msg => Dispatcher.Invoke(() => StatusText.Text = msg);

        InitializeAutoLockSelection();
        UpdateWinFspIndicator();
        UpdateEmptyState();
        UpdateArchivesState();

        Loaded += async (_, _) => await ProcessPendingRecoveriesAsync();
    }

    /// <summary>
    /// v2.4: Prompts the user interactively for any pending recovery items discovered on startup.
    /// Never deletes staged plaintext without password-authenticated full cryptographic verification.
    /// </summary>
    private async Task ProcessPendingRecoveriesAsync()
    {
        if (_vaultManager.StartupWarnings.Count > 0)
        {
            StatusText.Text = _vaultManager.StartupWarnings[0];
            System.Windows.MessageBox.Show(
                this,
                string.Join("\n\n", _vaultManager.StartupWarnings),
                "FolderVault — Startup Warning",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        foreach (var item in _vaultManager.PendingRecoveries.ToList())
        {
            if (item.Kind == PendingRecoveryKind.PendingPostCommitVerification)
            {
                var choice = System.Windows.MessageBox.Show(
                    this,
                    item.WarningMessage +
                    $"\n\nStaged folder: {item.StagedDeletePath}\n\n" +
                    "Click Yes to enter your password and run full cryptographic verification before deleting the staged copy, " +
                    "or No to leave the staged folder untouched for now.",
                    "Interrupted Protection — Cryptographic Verification Required",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,
                    MessageBoxResult.Yes);

                if (choice != MessageBoxResult.Yes)
                    continue;

                using var pwdDialog = new PasswordDialog(PasswordDialogMode.Unlock, item.DisplayName) { Owner = this };
                if (pwdDialog.ShowDialog() != true || pwdDialog.SecurePassword == null)
                    continue;

                try
                {
                    IsEnabled = false;
                    StatusText.Text = $"Running full cryptographic verification for '{item.DisplayName}'...";
                    bool ok = await _vaultManager.CompletePendingPostCommitRecoveryAsync(item, pwdDialog.SecurePassword);
                    if (!ok)
                    {
                        System.Windows.MessageBox.Show(
                            this,
                            "Incorrect password. The staged original folder was NOT deleted.",
                            "Verification Paused",
                            MessageBoxButton.OK,
                            MessageBoxImage.Warning);
                    }
                }
                catch (Exception ex)
                {
                    var rollback = System.Windows.MessageBox.Show(
                        this,
                        $"Cryptographic verification FAILED for '{item.DisplayName}'.\n" +
                        $"The staged original folder was preserved safely at:\n{item.StagedDeletePath}\n\n" +
                        $"Details: {ex.Message}\n\n" +
                        "Click Yes to restore the staged original folder back to its original path now, or No to leave it untouched.",
                        "Vault Integrity Verification Failed",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Error,
                        MessageBoxResult.Yes);

                    if (rollback == MessageBoxResult.Yes)
                    {
                        try { _vaultManager.RestoreStagedFolderFromRecovery(item); }
                        catch (Exception rbEx)
                        {
                            System.Windows.MessageBox.Show(this, rbEx.Message, "Restore Error", MessageBoxButton.OK, MessageBoxImage.Error);
                        }
                    }
                }
                finally
                {
                    IsEnabled = true;
                }
            }
            else if (item.Kind == PendingRecoveryKind.CorruptedTransactionJournal)
            {
                string summary =
                    $"{item.WarningMessage}\n\n" +
                    $"Quarantined journal: {item.QuarantinedJournalPath}\n" +
                    $"Original path exists: {item.OriginalFolderExists} ({item.OriginalFolderPath})\n" +
                    $"Staged folder exists: {item.StagedDeleteExists} ({item.StagedDeletePath})\n" +
                    $"Launcher exists: {item.LauncherExists}\n" +
                    $"Encrypted vault exists: {item.VaultStoreExists}";

                if (item.StagedDeleteExists && !item.OriginalFolderExists)
                {
                    var restore = System.Windows.MessageBox.Show(
                        this,
                        summary + "\n\nClick Yes to safely restore the staged folder back to its original path, or No to leave all files untouched.",
                        "Corrupted Transaction Journal — Safe Recovery",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning,
                        MessageBoxResult.No);

                    if (restore == MessageBoxResult.Yes)
                    {
                        try { _vaultManager.RestoreStagedFolderFromRecovery(item); }
                        catch (Exception ex)
                        {
                            System.Windows.MessageBox.Show(this, ex.Message, "Restore Error", MessageBoxButton.OK, MessageBoxImage.Error);
                        }
                    }
                }
                else
                {
                    System.Windows.MessageBox.Show(
                        this,
                        summary,
                        "Corrupted Transaction Journal — Manual Review",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                }
            }
            else if (item.Kind == PendingRecoveryKind.FailedStartupRecovery)
            {
                string summary =
                    $"{item.WarningMessage}\n\n" +
                    $"Error: {item.ErrorMessage}\n" +
                    $"Original path exists: {item.OriginalFolderExists} ({item.OriginalFolderPath})\n" +
                    $"Staged folder exists: {item.StagedDeleteExists} ({item.StagedDeletePath})\n" +
                    $"Transaction journal exists: {!string.IsNullOrWhiteSpace(item.TransactionFilePath) && System.IO.File.Exists(item.TransactionFilePath)} ({item.TransactionFilePath})\n" +
                    $"Encrypted vault exists: {item.VaultStoreExists} ({item.VaultStoreDir})";

                if (item.StagedDeleteExists && !item.OriginalFolderExists)
                {
                    var retry = System.Windows.MessageBox.Show(
                        this,
                        summary + "\n\nClose any apps locking files in the staged folder, then click Yes to retry restoring the staged folder to its original path, or No to leave everything untouched for now.",
                        "Startup Recovery Paused — Retry Restore?",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning,
                        MessageBoxResult.No);

                    if (retry == MessageBoxResult.Yes)
                    {
                        try { _vaultManager.RestoreStagedFolderFromRecovery(item); }
                        catch (Exception ex)
                        {
                            System.Windows.MessageBox.Show(this, ex.Message, "Restore Error", MessageBoxButton.OK, MessageBoxImage.Error);
                        }
                    }
                }
                else
                {
                    System.Windows.MessageBox.Show(
                        this,
                        summary,
                        "Startup Recovery Error — Preserved Safely",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                }
            }
        }
    }

    private void InitializeAutoLockSelection()
    {
        _isInitializingCombo = true;
        int current = _vaultManager.Settings.AutoLockMinutes;
        foreach (ComboBoxItem item in AutoLockCombo.Items)
        {
            if (int.TryParse(item.Tag?.ToString(), out int tagVal) && tagVal == current)
            {
                AutoLockCombo.SelectedItem = item;
                break;
            }
        }
        if (AutoLockCombo.SelectedIndex < 0)
            AutoLockCombo.SelectedIndex = 2;
        _isInitializingCombo = false;
    }

    private void UpdateWinFspIndicator()
    {
        if (VaultMountManager.IsWinFspInstalled(out string ver))
            WinFspStatusText.Text = $"WinFsp {ver} ready";
        else
            WinFspStatusText.Text = "WinFsp not installed (required to unlock)";
    }

    private void UpdateEmptyState()
    {
        EmptyStatePanel.Visibility = _vaultManager.Vaults.Count == 0
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void UpdateArchivesState()
    {
        bool hasArchives = _vaultManager.ArchivedVaults.Count > 0;
        ArchivesListView.Visibility = hasArchives ? Visibility.Visible : Visibility.Collapsed;
        EmptyArchivesText.Visibility = hasArchives ? Visibility.Collapsed : Visibility.Visible;
    }

    private void RestoreArchive_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not ArchivedVaultItem item)
            return;

        try
        {
            var restored = _vaultManager.RestoreArchivedVault(item);
            VaultListView.SelectedItem = restored;
            UpdateButtonStates();
            if (restored.HasConflictWarning)
            {
                System.Windows.MessageBox.Show(
                    this,
                    $"Restored '{restored.DisplayName}' to the list.\n\n{restored.ConflictWarning}",
                    "Folder Path Conflict",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, "Restore Archive Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void Vaults_CollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        UpdateEmptyState();
        UpdateButtonStates();
    }

    private void UpdateButtonStates()
    {
        var selected = VaultListView.SelectedItem as VaultViewModel;
        bool hasSelection = selected != null;
        UnlockButton.IsEnabled = hasSelection && selected!.IsLocked;
        LockButton.IsEnabled = hasSelection && selected!.IsUnlocked;
        ChangePasswordButton.IsEnabled = hasSelection;
        UnprotectButton.IsEnabled = hasSelection;
    }

    public void BringToFront()
    {
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    public async void HandleExternalUnlockRequest(string stubPath)
    {
        BringToFront();
        var vm = _vaultManager.ResolveStubFile(stubPath, out string? relocatedFolderPath);
        if (vm == null)
        {
            System.Windows.MessageBox.Show(
                this,
                $"Could not find a matching protected folder for:\n{stubPath}",
                "FolderVault",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        string? confirmedRelocation = null;
        if (!string.IsNullOrEmpty(relocatedFolderPath))
        {
            var confirmMove = System.Windows.MessageBox.Show(
                this,
                $"This protected folder launcher is at a new location:\n\n" +
                $"Registered path: {vm.OriginalFolderPath}\n" +
                $"Launcher path:   {relocatedFolderPath}\n\n" +
                "Only approve if YOU intentionally moved this launcher. Click Yes to update the mount path after verifying your password, or No to cancel.",
                "Confirm Folder Relocation",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);

            if (confirmMove != MessageBoxResult.Yes)
                return;
            confirmedRelocation = relocatedFolderPath;
        }

        VaultListView.SelectedItem = vm;
        await PromptAndUnlockAsync(vm, confirmedRelocation);
    }

    private async void ProtectFolder_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new WinForms.FolderBrowserDialog
        {
            Description = "Select a local NTFS folder to protect with AES-256-GCM encryption",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = true
        };

        if (dialog.ShowDialog() != WinForms.DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
            return;

        string folderPath = dialog.SelectedPath;
        string folderName = System.IO.Path.GetFileName(folderPath.TrimEnd('\\'));

        if (VaultManager.IsInsideOneDrive(folderPath))
        {
            var odWarn = System.Windows.MessageBox.Show(
                this,
                $"'{folderName}' is inside a OneDrive-synced folder:\n{folderPath}\n\n" +
                "OneDrive's cloud-filter driver can conflict with NTFS directory mounts and sync stubs. " +
                "For best reliability, move the folder outside OneDrive (e.g. C:\\Vaults\\) before protecting it.\n\n" +
                "Continue protecting this OneDrive path anyway?",
                "OneDrive Folder Warning",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);
            if (odWarn != MessageBoxResult.Yes)
                return;
        }

        using var pwdDialog = new PasswordDialog(PasswordDialogMode.Create, folderName) { Owner = this };
        if (pwdDialog.ShowDialog() != true || pwdDialog.SecurePassword == null)
            return;

        try
        {
            IsEnabled = false;
            StatusText.Text = $"Encrypting & independently verifying '{folderName}'...";
            var vm = await _vaultManager.ProtectFolderAsync(folderPath, pwdDialog.SecurePassword);
            VaultListView.SelectedItem = vm;
            UpdateButtonStates();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                this,
                $"Protection was aborted safely. Your original folder was NOT deleted.\n\nDetails: {ex.Message}",
                "Protection Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            StatusText.Text = "Protection failed (original files untouched).";
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private async void UnlockFolder_Click(object sender, RoutedEventArgs e)
    {
        if (VaultListView.SelectedItem is VaultViewModel vm)
            await PromptAndUnlockAsync(vm);
    }

    private async Task PromptAndUnlockAsync(VaultViewModel vm, string? confirmedRelocatedFolderPath = null)
    {
        if (vm.IsUnlocked)
        {
            VaultManager.OpenFolderInExplorer(vm.OriginalFolderPath);
            return;
        }

        using var pwdDialog = new PasswordDialog(PasswordDialogMode.Unlock, vm.DisplayName) { Owner = this };
        if (pwdDialog.ShowDialog() != true || pwdDialog.SecurePassword == null)
            return;

        try
        {
            IsEnabled = false;
            StatusText.Text = $"Verifying password for '{vm.DisplayName}'...";
            bool ok = await _vaultManager.UnlockVaultAsync(
                vm.VaultId,
                pwdDialog.SecurePassword,
                openInExplorer: true,
                confirmedRelocatedFolderPath: confirmedRelocatedFolderPath);
            if (!ok)
            {
                System.Windows.MessageBox.Show(
                    this,
                    "Incorrect password (or vault metadata failed integrity verification). Please try again.",
                    "Unlock Failed",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                StatusText.Text = "Incorrect password.";
            }
            UpdateButtonStates();
        }
        catch (ManifestRecoveryRequiredException mrex)
        {
            if (ConfirmOpenManifestBackup(vm.DisplayName, mrex))
            {
                try
                {
                    StatusText.Text = $"Restoring backup index for '{vm.DisplayName}'...";
                    bool recovered = await _vaultManager.RecoverVaultManifestFromBackupAsync(vm.VaultId, pwdDialog.SecurePassword);
                    if (recovered)
                    {
                        await _vaultManager.UnlockVaultAsync(
                            vm.VaultId,
                            pwdDialog.SecurePassword,
                            openInExplorer: true,
                            confirmedRelocatedFolderPath: confirmedRelocatedFolderPath);
                        UpdateButtonStates();
                        return;
                    }
                }
                catch (Exception recEx)
                {
                    System.Windows.MessageBox.Show(this, recEx.Message, "Backup Recovery Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    StatusText.Text = "Backup recovery failed.";
                }
            }
            else
            {
                StatusText.Text = "Unlock cancelled (damaged index left untouched).";
            }
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, "Unlock Error", MessageBoxButton.OK, MessageBoxImage.Error);
            StatusText.Text = "Unlock error.";
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private void LockFolder_Click(object sender, RoutedEventArgs e)
    {
        if (VaultListView.SelectedItem is not VaultViewModel vm) return;
        try
        {
            var result = _vaultManager.TryLockVault(vm.VaultId, force: false, out int openHandles);
            if (result == LockAttemptResult.BlockedByOpenHandles)
            {
                var confirm = System.Windows.MessageBox.Show(
                    this,
                    $"There are currently {openHandles} open file handle(s) inside '{vm.DisplayName}'.\n\n" +
                    "Force-locking while applications still have files open can cause unsaved edits to be lost.\n\n" +
                    "Click No to cancel and close your files first, or Yes to force-lock anyway.",
                    "Open Files Detected — Confirm Force Lock",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,
                    MessageBoxResult.No);

                if (confirm == MessageBoxResult.Yes)
                    _vaultManager.TryLockVault(vm.VaultId, force: true, out _);
            }
            UpdateButtonStates();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, "Lock Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        int openHandles = _vaultManager.GetTotalOpenFileHandleCount();
        if (openHandles > 0)
        {
            var confirm = System.Windows.MessageBox.Show(
                this,
                $"Closing FolderVault will lock all unlocked folders, but {openHandles} file handle(s) are still open.\n\n" +
                "Force-locking now may cause unsaved edits in open apps to be lost.\n\n" +
                "Click No to stay open so you can save and close your files first, or Yes to force-lock and exit.",
                "Open Files Detected — Confirm Exit",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);

            if (confirm != MessageBoxResult.Yes)
                e.Cancel = true;
        }
    }

    private async void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        if (VaultListView.SelectedItem is not VaultViewModel vm) return;

        using var pwdDialog = new PasswordDialog(PasswordDialogMode.Change, vm.DisplayName) { Owner = this };
        if (pwdDialog.ShowDialog() != true || pwdDialog.CurrentSecurePassword == null || pwdDialog.SecurePassword == null)
            return;

        try
        {
            IsEnabled = false;
            StatusText.Text = $"Updating password for '{vm.DisplayName}'...";
            bool ok = await _vaultManager.ChangePasswordAsync(vm.VaultId, pwdDialog.CurrentSecurePassword, pwdDialog.SecurePassword);
            if (!ok)
            {
                System.Windows.MessageBox.Show(this, "Current password is incorrect.", "Password Change Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
                StatusText.Text = "Current password was incorrect.";
            }
            else
            {
                System.Windows.MessageBox.Show(this, $"Password updated for '{vm.DisplayName}'.", "FolderVault", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private async void UnprotectFolder_Click(object sender, RoutedEventArgs e)
    {
        if (VaultListView.SelectedItem is not VaultViewModel vm) return;

        var confirm = System.Windows.MessageBox.Show(
            this,
            $"Decrypt '{vm.DisplayName}' back into a normal unprotected Windows folder?\n\n" +
            "Your encrypted backup will be safely archived under %LOCALAPPDATA%\\FolderVault\\Archives\\ rather than deleted.",
            "Remove Protection",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question,
            MessageBoxResult.No);
        if (confirm != MessageBoxResult.Yes)
            return;

        using var pwdDialog = new PasswordDialog(PasswordDialogMode.Unlock, vm.DisplayName) { Owner = this };
        if (pwdDialog.ShowDialog() != true || pwdDialog.SecurePassword == null)
            return;

        try
        {
            IsEnabled = false;
            StatusText.Text = $"Restoring '{vm.DisplayName}'...";
            var (ok, archivePath) = await _vaultManager.UnprotectVaultAsync(vm.VaultId, pwdDialog.SecurePassword);
            if (!ok)
            {
                System.Windows.MessageBox.Show(this, "Incorrect password.", "FolderVault", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            else
            {
                System.Windows.MessageBox.Show(
                    this,
                    $"'{vm.DisplayName}' has been restored.\n\nEncrypted backup archived at:\n{archivePath}",
                    "FolderVault",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            UpdateButtonStates();
        }
        catch (ManifestRecoveryRequiredException mrex)
        {
            if (ConfirmOpenManifestBackup(vm.DisplayName, mrex))
            {
                try
                {
                    StatusText.Text = $"Restoring backup index for '{vm.DisplayName}'...";
                    bool recovered = await _vaultManager.RecoverVaultManifestFromBackupAsync(vm.VaultId, pwdDialog.SecurePassword);
                    if (recovered)
                    {
                        var (ok, archivePath) = await _vaultManager.UnprotectVaultAsync(vm.VaultId, pwdDialog.SecurePassword);
                        if (ok)
                        {
                            System.Windows.MessageBox.Show(
                                this,
                                $"'{vm.DisplayName}' has been restored.\n\nEncrypted backup archived at:\n{archivePath}",
                                "FolderVault",
                                MessageBoxButton.OK,
                                MessageBoxImage.Information);
                        }
                        UpdateButtonStates();
                        return;
                    }
                }
                catch (Exception recEx)
                {
                    System.Windows.MessageBox.Show(this, recEx.Message, "Backup Recovery Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
            StatusText.Text = "Remove protection cancelled (damaged index left untouched).";
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private bool ConfirmOpenManifestBackup(string displayName, ManifestRecoveryRequiredException ex)
    {
        string backupTime = ex.BackupLastWriteUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
        var openBackupButton = new WinForms.TaskDialogCommandLinkButton(
            $"Open the older backup (files changed after {backupTime} may be missing)",
            "Keeps the damaged manifest.enc as manifest.enc.damaged-<timestamp> and loads manifest.enc.bak.");
        var cancelButton = WinForms.TaskDialogButton.Cancel;

        var page = new WinForms.TaskDialogPage
        {
            Caption = $"Damaged Vault Index — {displayName}",
            Heading = $"The vault index for '{displayName}' failed integrity verification",
            Text =
                "The primary index (manifest.enc) is damaged or corrupted.\n" +
                $"An older backup (manifest.enc.bak) from {backupTime} is available.\n\n" +
                "Choose whether to open the older backup or cancel and leave all files untouched.",
            Icon = WinForms.TaskDialogIcon.Warning,
            Buttons = { openBackupButton, cancelButton },
            DefaultButton = cancelButton
        };

        var result = WinForms.TaskDialog.ShowDialog(new WindowInteropHelper(this).Handle, page);
        return result == openBackupButton;
    }

    private void AutoLockCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializingCombo) return;
        if (AutoLockCombo.SelectedItem is ComboBoxItem item &&
            int.TryParse(item.Tag?.ToString(), out int minutes))
        {
            _vaultManager.UpdateAutoLockMinutes(minutes);
            StatusText.Text = minutes == 0
                ? "Auto-lock disabled."
                : $"Auto-lock set to {minutes} minutes of inactivity (pauses if files are open).";
        }
    }

    private void VaultListView_SelectionChanged(object sender, SelectionChangedEventArgs e)
        => UpdateButtonStates();

    private async void VaultListView_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (VaultListView.SelectedItem is VaultViewModel vm)
            await PromptAndUnlockAsync(vm);
    }
}

using System.Security;
using System.Security.Cryptography;
using System.Windows;
using FolderVault.Crypto;

namespace FolderVault.UI;

public enum PasswordDialogMode
{
    Unlock,
    Create,
    Change
}

/// <summary>
/// Hardened v2 PasswordDialog using PasswordBox.SecurePassword (SecureString) so plaintext
/// passwords are never materialized as immutable managed System.String objects on the heap.
/// </summary>
public partial class PasswordDialog : Window, IDisposable
{
    private readonly PasswordDialogMode _mode;

    public SecureString? CurrentSecurePassword { get; private set; }
    public SecureString? SecurePassword { get; private set; }

    public PasswordDialog(PasswordDialogMode mode, string folderName)
    {
        InitializeComponent();
        DarkTitleBarHelper.ApplyDarkTitleBar(this);
        _mode = mode;

        switch (mode)
        {
            case PasswordDialogMode.Unlock:
                Title = $"Unlock {folderName}";
                TitleText.Text = $"Unlock \"{folderName}\"";
                SubtitleText.Text = "Enter your password to decrypt and open this folder.";
                PrimaryPasswordLabel.Text = "Password";
                ConfirmButton.Content = "Unlock";
                Loaded += (_, _) => PrimaryPasswordBox.Focus();
                break;

            case PasswordDialogMode.Create:
                Title = $"Protect {folderName}";
                TitleText.Text = $"Protect \"{folderName}\"";
                SubtitleText.Text = "Choose a strong password (at least 8 characters). This password is never stored—if lost, the folder cannot be recovered.";
                PrimaryPasswordLabel.Text = "New password";
                ConfirmPasswordPanel.Visibility = Visibility.Visible;
                ConfirmButton.Content = "Protect Folder";
                Loaded += (_, _) => PrimaryPasswordBox.Focus();
                break;

            case PasswordDialogMode.Change:
                Title = $"Change Password — {folderName}";
                TitleText.Text = $"Change password for \"{folderName}\"";
                SubtitleText.Text = "Enter your current password and choose a new password.";
                CurrentPasswordPanel.Visibility = Visibility.Visible;
                PrimaryPasswordLabel.Text = "New password";
                ConfirmPasswordPanel.Visibility = Visibility.Visible;
                ConfirmButton.Content = "Update Password";
                Loaded += (_, _) => CurrentPasswordBox.Focus();
                break;
        }
    }

    private void Confirm_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Visibility = Visibility.Collapsed;

        using SecureString primary = PrimaryPasswordBox.SecurePassword;
        if (_mode == PasswordDialogMode.Change)
        {
            using SecureString current = CurrentPasswordBox.SecurePassword;
            if (current.Length == 0)
            {
                ShowError("Please enter your current password.");
                return;
            }
            CurrentSecurePassword?.Dispose();
            CurrentSecurePassword = current.Copy();
        }

        if (primary.Length == 0)
        {
            ShowError("Please enter a password.");
            return;
        }

        if (_mode is PasswordDialogMode.Create or PasswordDialogMode.Change)
        {
            if (primary.Length < 8)
            {
                ShowError("Password must be at least 8 characters long.");
                return;
            }

            using SecureString confirm = ConfirmPasswordBox.SecurePassword;
            if (!AreSecureStringsEqual(primary, confirm))
            {
                ShowError("Passwords do not match.");
                return;
            }
        }

        SecurePassword?.Dispose();
        SecurePassword = primary.Copy();
        DialogResult = true;
        Close();
    }

    private static bool AreSecureStringsEqual(SecureString a, SecureString b)
    {
        byte[] aBytes = MemoryHardening.SecureStringToUtf8Bytes(a);
        byte[] bBytes = MemoryHardening.SecureStringToUtf8Bytes(b);
        try
        {
            return CryptographicOperations.FixedTimeEquals(aBytes, bBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aBytes);
            CryptographicOperations.ZeroMemory(bBytes);
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorText.Visibility = Visibility.Visible;
    }

    public void Dispose()
    {
        CurrentSecurePassword?.Dispose();
        SecurePassword?.Dispose();
    }
}

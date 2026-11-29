using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace FolderVault.Services;

/// <summary>
/// Zero-admin HKCU shell integration for .fvault protected-folder launchers,
/// plus Windows 11 UserChoice override detection.
/// </summary>
public static class ShellIntegration
{
    public const string Extension = ".fvault";
    public const string ProgId = "FolderVault.ProtectedFolder";
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "FolderVault";

    [DllImport("shell32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern void SHChangeNotify(uint wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);

    private const uint SHCNE_ASSOCCHANGED = 0x08000000;
    private const uint SHCNF_IDLIST = 0x0000;

    public static void RegisterFileAssociation(string exePath)
    {
        using (var classesRoot = Registry.CurrentUser.CreateSubKey(@"Software\Classes"))
        {
            RemoveNeverShowExt(classesRoot);

            using (var extKey = classesRoot.CreateSubKey(Extension))
            {
                extKey.SetValue(string.Empty, ProgId);
                extKey.SetValue("PerceivedType", "system");
                extKey.DeleteValue("NeverShowExt", throwOnMissingValue: false);
            }

            using (var progKey = classesRoot.CreateSubKey(ProgId))
            {
                progKey.SetValue(string.Empty, "Protected Folder (FolderVault)");
                progKey.DeleteValue("NeverShowExt", throwOnMissingValue: false);

                using (var iconKey = progKey.CreateSubKey("DefaultIcon"))
                    iconKey.SetValue(string.Empty, @"%SystemRoot%\System32\shell32.dll,47");

                using (var openCmd = progKey.CreateSubKey(@"shell\open\command"))
                    openCmd.SetValue(string.Empty, $"\"{exePath}\" --unlock \"%1\"");

                using (var openVerb = progKey.CreateSubKey(@"shell\open"))
                    openVerb.SetValue(string.Empty, "Unlock Protected Folder...");
            }
        }

        NotifyShellAssociationChanged();
    }

    /// <summary>
    /// Removes legacy NeverShowExt entries from .fvault and its ProgId so users always see
    /// the real .fvault extension in Windows Explorer.
    /// </summary>
    public static void RemoveNeverShowExt(RegistryKey classesRoot)
    {
        string? priorProgId = null;
        using (var extKey = classesRoot.OpenSubKey(Extension, writable: true))
        {
            if (extKey != null)
            {
                priorProgId = extKey.GetValue(string.Empty) as string;
                extKey.DeleteValue("NeverShowExt", throwOnMissingValue: false);
            }
        }

        foreach (string candidateProgId in new[] { ProgId, priorProgId }
                     .Where(p => !string.IsNullOrWhiteSpace(p))
                     .Distinct(StringComparer.OrdinalIgnoreCase)!)
        {
            using var progKey = classesRoot.OpenSubKey(candidateProgId!, writable: true);
            progKey?.DeleteValue("NeverShowExt", throwOnMissingValue: false);
        }
    }

    /// <summary>
    /// Detects if Windows 11 FileExts\.fvault\UserChoice has been overridden to another app
    /// (for example, if the user previously chose "Open with -> Notepad -> Always").
    /// </summary>
    public static bool IsUserChoiceOverridden(out string? conflictingProgId)
    {
        conflictingProgId = null;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                $@"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{Extension}\UserChoice");
            string? current = key?.GetValue("ProgId") as string;
            if (!string.IsNullOrEmpty(current) && !current.Equals(ProgId, StringComparison.OrdinalIgnoreCase))
            {
                conflictingProgId = current;
                return true;
            }
        }
        catch { }
        return false;
    }

    public static void UnregisterFileAssociation()
    {
        Registry.CurrentUser.DeleteSubKeyTree($@"Software\Classes\{Extension}", throwOnMissingSubKey: false);
        Registry.CurrentUser.DeleteSubKeyTree($@"Software\Classes\{ProgId}", throwOnMissingSubKey: false);
        NotifyShellAssociationChanged();
    }

    public static void SetStartWithWindows(bool enable, string exePath)
    {
        using var runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true)
                           ?? Registry.CurrentUser.CreateSubKey(RunKeyPath);
        if (enable)
            runKey.SetValue(RunValueName, $"\"{exePath}\" --minimized");
        else
            runKey.DeleteValue(RunValueName, throwOnMissingValue: false);
    }

    private static void NotifyShellAssociationChanged()
    {
        try { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, IntPtr.Zero, IntPtr.Zero); } catch { }
    }
}

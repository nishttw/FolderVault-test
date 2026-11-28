using System.Diagnostics;
using System.Windows;
using FolderVault.Crypto;
using FolderVault.Services;
using FolderVault.UI;

namespace FolderVault;

public partial class App : System.Windows.Application
{
    private Mutex? _singleInstanceMutex;
    private SingleInstanceIpc? _ipc;
    private VaultManager? _vaultManager;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        MemoryHardening.SuppressProcessCrashDumps();

        string? unlockStubPath = ParseUnlockArg(e.Args);
        bool startMinimized = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));

        string mutexName = $"Local\\FolderVault_v2_SingleInstance_{Environment.UserName}";
        _singleInstanceMutex = new Mutex(initiallyOwned: true, mutexName, out bool isFirstInstance);
        _ipc = new SingleInstanceIpc();

        if (!isFirstInstance)
        {
            string msg = !string.IsNullOrEmpty(unlockStubPath) ? $"UNLOCK:{unlockStubPath}" : "SHOW";
            _ipc.TryForwardToRunningInstance(msg);
            Shutdown();
            return;
        }

        string? exePath = Process.GetCurrentProcess().MainModule?.FileName;
        if (!string.IsNullOrEmpty(exePath))
        {
            try { ShellIntegration.RegisterFileAssociation(exePath); } catch { }
        }

        _vaultManager = new VaultManager();
        _mainWindow = new MainWindow(_vaultManager);
        MainWindow = _mainWindow;

        _ipc.UnlockRequested += stubPath =>
            Dispatcher.Invoke(() => _mainWindow.HandleExternalUnlockRequest(stubPath));
        _ipc.ShowMainWindowRequested += () =>
            Dispatcher.Invoke(() => _mainWindow.BringToFront());
        _ipc.StartServer();

        if (startMinimized)
            _mainWindow.WindowState = WindowState.Minimized;
        _mainWindow.Show();

        if (ShellIntegration.IsUserChoiceOverridden(out string? conflictingProgId))
        {
            System.Windows.MessageBox.Show(
                _mainWindow,
                $"Windows 11 currently associates .fvault files with '{conflictingProgId}' instead of FolderVault.\n\n" +
                "To restore double-click unlocking, open Settings -> Apps -> Default apps -> search '.fvault' -> choose FolderVault.",
                "File Association Override Detected",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        if (!string.IsNullOrEmpty(unlockStubPath))
            _mainWindow.HandleExternalUnlockRequest(unlockStubPath);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _vaultManager?.Dispose(); } catch { }
        try { _ipc?.Dispose(); } catch { }
        try { _singleInstanceMutex?.ReleaseMutex(); _singleInstanceMutex?.Dispose(); } catch { }
        base.OnExit(e);
    }

    private static string? ParseUnlockArg(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].Equals("--unlock", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                return args[i + 1];
            if (args[i].EndsWith(ShellIntegration.Extension, StringComparison.OrdinalIgnoreCase))
                return args[i];
        }
        return null;
    }
}

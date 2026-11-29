using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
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
    private int _isShowingErrorDialog;

    protected override void OnStartup(StartupEventArgs e)
    {
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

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
            try
            {
                ShellIntegration.RegisterFileAssociation(exePath);
            }
            catch (Exception ex)
            {
                SafeExceptionLogger.Log("App.RegisterFileAssociation", ex);
                ShowPlainErrorMessage("FolderVault could not register the .fvault file association.");
            }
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
        TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;
        DispatcherUnhandledException -= OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException -= OnDomainUnhandledException;

        try { _vaultManager?.Dispose(); } catch (Exception ex) { SafeExceptionLogger.Log("App.OnExit.VaultManagerDispose", ex); }
        try { _ipc?.Dispose(); } catch (Exception ex) { SafeExceptionLogger.Log("App.OnExit.IpcDispose", ex); }
        try { _singleInstanceMutex?.ReleaseMutex(); _singleInstanceMutex?.Dispose(); } catch { }
        base.OnExit(e);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        SafeExceptionLogger.Log("App.DispatcherUnhandledException", e.Exception);
        ShowPlainErrorMessage($"An unexpected UI error occurred ({e.Exception.GetType().Name}).");
        e.Handled = true;
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        Exception ex = e.ExceptionObject as Exception
            ?? new Exception($"Non-exception unhandled object: {e.ExceptionObject?.GetType().Name ?? "null"}");
        SafeExceptionLogger.Log($"App.DomainUnhandledException(Terminating={e.IsTerminating})", ex);
        ShowPlainErrorMessage($"An unexpected application error occurred ({ex.GetType().Name}).");
    }

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        SafeExceptionLogger.Log("App.UnobservedTaskException", e.Exception);
        e.SetObserved();
        Dispatcher.BeginInvoke(() =>
            ShowPlainErrorMessage($"An unexpected background task error occurred ({e.Exception.GetType().Name})."));
    }

    private void ShowPlainErrorMessage(string summary)
    {
        if (!Environment.UserInteractive)
            return;
        if (Interlocked.Exchange(ref _isShowingErrorDialog, 1) != 0)
            return;
        try
        {
            System.Windows.MessageBox.Show(
                SafeExceptionLogger.BuildUserErrorMessage(summary),
                "FolderVault Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        catch
        {
        }
        finally
        {
            Volatile.Write(ref _isShowingErrorDialog, 0);
        }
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

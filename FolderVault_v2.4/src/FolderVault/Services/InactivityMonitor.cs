using System.Runtime.InteropServices;

namespace FolderVault.Services;

public sealed class InactivityMonitor : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    private readonly System.Threading.Timer _timer;
    private readonly Func<int> _getTimeoutMinutes;
    private readonly Action<TimeSpan> _onIdleCheck;
    private volatile bool _disposed;

    public InactivityMonitor(Func<int> getTimeoutMinutes, Action<TimeSpan> onIdleCheck)
    {
        _getTimeoutMinutes = getTimeoutMinutes;
        _onIdleCheck = onIdleCheck;
        _timer = new System.Threading.Timer(Tick, null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
    }

    public static TimeSpan GetSystemIdleTime()
    {
        var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        if (!GetLastInputInfo(ref info))
            return TimeSpan.Zero;

        uint tickCount = unchecked((uint)Environment.TickCount);
        uint idleMs = unchecked(tickCount - info.dwTime);
        return TimeSpan.FromMilliseconds(idleMs);
    }

    private void Tick(object? state)
    {
        if (_disposed)
            return;
        try
        {
            int timeoutMinutes = _getTimeoutMinutes();
            if (timeoutMinutes <= 0)
                return;

            _onIdleCheck(GetSystemIdleTime());
        }
        catch (Exception ex)
        {
            SafeExceptionLogger.Log("InactivityMonitor.Tick", ex);
        }
    }

    public void Dispose()
    {
        _disposed = true;
        try { _timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { }
        using var wait = new ManualResetEvent(false);
        try
        {
            if (_timer.Dispose(wait))
                wait.WaitOne(TimeSpan.FromSeconds(1));
        }
        catch (ObjectDisposedException) { }
    }
}

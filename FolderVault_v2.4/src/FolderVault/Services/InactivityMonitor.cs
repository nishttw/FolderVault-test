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

    public void Dispose() => _timer.Dispose();
}

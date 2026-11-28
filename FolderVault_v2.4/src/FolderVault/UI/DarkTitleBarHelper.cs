using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace FolderVault.UI;

public static class DarkTitleBarHelper
{
    private const int DWMWA_USE_IMMUTABLE_DARK_MODE = 20;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static void ApplyDarkTitleBar(Window window)
    {
        window.SourceInitialized += (_, _) =>
        {
            IntPtr hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero) return;
            int enabled = 1;
            _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMUTABLE_DARK_MODE, ref enabled, sizeof(int));
        };
    }
}

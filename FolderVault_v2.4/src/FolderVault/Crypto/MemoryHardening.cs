using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace FolderVault.Crypto;

/// <summary>
/// Best-effort process & key memory hardening helpers for Windows 11.
///
/// Honest security note:
/// VirtualLock, SecureString conversion, and WER crash-dump suppression reduce exposure
/// of key material inside FolderVault's own process, but they do NOT prevent all Windows
/// plaintext leakage (such as hibernation files, OS thumbnail caches, Windows Defender
/// kernel scanning, Recent Files/Jump Lists, or third-party app %TEMP%/AutoRecover files).
/// </summary>
public static class MemoryHardening
{
    private const uint SEM_NOGPFAULTERRORBOX = 0x0002;
    private const uint WER_FAULT_REPORTING_NO_UI = 0x0020;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualLock(IntPtr lpAddress, UIntPtr dwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualUnlock(IntPtr lpAddress, UIntPtr dwSize);

    [DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint uMode);

    [DllImport("kernel32.dll")]
    private static extern int WerSetFlags(uint dwFlags);

    /// <summary>
    /// Best-effort suppression of Windows Error Reporting crash dumps for this process.
    /// </summary>
    public static void SuppressProcessCrashDumps()
    {
        try { SetErrorMode(SEM_NOGPFAULTERRORBOX); } catch { }
        try { _ = WerSetFlags(WER_FAULT_REPORTING_NO_UI); } catch { }
    }

    /// <summary>
    /// Converts a SecureString directly to a UTF-8 byte array without creating an immutable
    /// managed System.String copy on the GC heap. Caller MUST zero the returned array.
    /// </summary>
    public static byte[] SecureStringToUtf8Bytes(SecureString securePassword)
    {
        if (securePassword == null || securePassword.Length == 0)
            return Array.Empty<byte>();

        IntPtr bstr = IntPtr.Zero;
        char[] chars = new char[securePassword.Length];
        try
        {
            bstr = Marshal.SecureStringToGlobalAllocUnicode(securePassword);
            Marshal.Copy(bstr, chars, 0, chars.Length);
            return Encoding.UTF8.GetBytes(chars);
        }
        finally
        {
            Array.Clear(chars, 0, chars.Length);
            if (bstr != IntPtr.Zero)
                Marshal.ZeroFreeGlobalAllocUnicode(bstr);
        }
    }

    /// <summary>
    /// Holds a pinned key buffer with best-effort Win32 VirtualLock to discourage paging to pagefile.sys,
    /// and zeroes the buffer deterministically on Dispose().
    /// </summary>
    public sealed class PinnedKeyBuffer : IDisposable
    {
        private readonly byte[] _bytes;
        private GCHandle _handle;
        private bool _locked;
        private bool _disposed;

        public byte[] Bytes
        {
            get
            {
                if (_disposed) throw new ObjectDisposedException(nameof(PinnedKeyBuffer));
                return _bytes;
            }
        }

        public PinnedKeyBuffer(byte[] keyBytes)
        {
            _bytes = new byte[keyBytes.Length];
            Buffer.BlockCopy(keyBytes, 0, _bytes, 0, keyBytes.Length);
            _handle = GCHandle.Alloc(_bytes, GCHandleType.Pinned);
            try
            {
                _locked = VirtualLock(_handle.AddrOfPinnedObject(), (UIntPtr)_bytes.Length);
            }
            catch
            {
                _locked = false;
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;

            CryptographicOperations.ZeroMemory(_bytes);
            if (_locked)
            {
                try { VirtualUnlock(_handle.AddrOfPinnedObject(), (UIntPtr)_bytes.Length); } catch { }
                _locked = false;
            }
            if (_handle.IsAllocated)
                _handle.Free();
        }
    }
}

using System.IO.Pipes;
using System.Text;

namespace FolderVault.Services;

/// <summary>
/// Hardened single-instance Named Pipe IPC restricted strictly to the current Windows user
/// via PipeOptions.CurrentUserOnly.
/// </summary>
public sealed class SingleInstanceIpc : IDisposable
{
    private readonly string _pipeName;
    private readonly CancellationTokenSource _cts = new();
    private Task? _listenTask;
    private volatile bool _disposed;

    public event Action<string>? UnlockRequested;
    public event Action? ShowMainWindowRequested;

    public SingleInstanceIpc()
    {
        string userSanitized = Environment.UserName.Replace("\\", "_").Replace("/", "_");
        _pipeName = $"FolderVault_IPC_v2_{userSanitized}";
    }

    public void StartServer()
    {
        _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token));
    }

    public bool TryForwardToRunningInstance(string message)
    {
        try
        {
            using var client = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.Out,
                PipeOptions.CurrentUserOnly);
            client.Connect(timeout: 1200);
            byte[] bytes = Encoding.UTF8.GetBytes(message);
            client.Write(bytes, 0, bytes.Length);
            client.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var server = new NamedPipeServerStream(
                    _pipeName,
                    PipeDirection.In,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                using var reader = new StreamReader(server, Encoding.UTF8);
                string message = await reader.ReadToEndAsync(ct).ConfigureAwait(false);

                if (message.StartsWith("UNLOCK:", StringComparison.Ordinal))
                {
                    string stubPath = message["UNLOCK:".Length..].Trim();
                    UnlockRequested?.Invoke(stubPath);
                }
                else
                {
                    ShowMainWindowRequested?.Invoke();
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                SafeExceptionLogger.Log("SingleInstanceIpc.ListenLoop", ex);
                await Task.Delay(250, ct).ConfigureAwait(false);
            }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        try { _listenTask?.Wait(TimeSpan.FromMilliseconds(500)); } catch { }
        try { _cts.Dispose(); } catch { }
    }
}

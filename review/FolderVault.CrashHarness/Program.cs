using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using FolderVault.Services;

namespace FolderVault.CrashHarness;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: CrashHarness <protect|write> ...");
            return 2;
        }

        string mode = args[0].ToLowerInvariant();
        if (mode == "protect")
            return await RunProtectAsync(args);
        if (mode == "write")
            return await RunWriteAsync(args);

        Console.Error.WriteLine($"Unknown mode: {mode}");
        return 2;
    }

    private static async Task<int> RunProtectAsync(string[] args)
    {
        if (args.Length < 6) return 2;
        string appData = args[1];
        string sandboxRoot = args[2];
        string targetFolder = args[3];
        byte[] password = Encoding.UTF8.GetBytes(args[4]);
        string markerFile = args[5];

        AppendLineDurable(markerFile, "STARTED");
        Console.WriteLine("READY:PROTECT");
        Console.Out.Flush();

        using var manager = new VaultManager(
            appData,
            enableInactivityTimer: false,
            additionalRecoverySearchRoots: new[] { sandboxRoot });

        await manager.ProtectFolderAsync(targetFolder, password);

        AppendLineDurable(markerFile, "COMPLETED");
        Console.WriteLine("DONE:PROTECT");
        Console.Out.Flush();
        return 0;
    }

    private static async Task<int> RunWriteAsync(string[] args)
    {
        if (args.Length < 8) return 2;
        string appData = args[1];
        string sandboxRoot = args[2];
        string vaultId = args[3];
        string targetFolder = args[4];
        byte[] password = Encoding.UTF8.GetBytes(args[5]);
        string logFile = args[6];
        int seed = int.Parse(args[7]);
        int itemCount = (args.Length >= 9 && int.TryParse(args[8], out int parsedCount) && parsedCount > 0)
            ? parsedCount
            : 60;

        using var manager = new VaultManager(
            appData,
            enableInactivityTimer: false,
            additionalRecoverySearchRoots: new[] { sandboxRoot });

        bool unlocked = await manager.UnlockVaultAsync(vaultId, password, openInExplorer: false);
        if (!unlocked)
        {
            Console.Error.WriteLine("Unlock failed in CrashHarness.");
            return 3;
        }

        byte[] baseline = GenerateDeterministicPayload(seed, "committed_baseline.bin", 32 * 1024);
        string baselineHash = Convert.ToHexString(SHA256.HashData(baseline));
        string baselinePath = Path.Combine(targetFolder, "committed_baseline.bin");
        AppendLineDurable(logFile, $"INFLIGHT|committed_baseline.bin|{baselineHash}|{baseline.Length}");
        using (var fs = new FileStream(baselinePath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(baseline, 0, baseline.Length);
            fs.Flush(flushToDisk: true);
        }
        AppendLineDurable(logFile, $"COMMITTED|committed_baseline.bin|{baselineHash}|{baseline.Length}");

        Console.WriteLine("READY:WRITE");
        Console.Out.Flush();

        for (int i = 0; i < itemCount; i++)
        {
            bool largeStream = (i % 4 == 0);
            string name = largeStream ? $"stream_{i:D4}.bin" : $"item_{i:D4}.bin";
            int size = largeStream ? 288 * 1024 : (8192 + (i % 4) * 4096);
            byte[] payload = GenerateDeterministicPayload(seed, name, size);
            string expectedHash = Convert.ToHexString(SHA256.HashData(payload));

            AppendLineDurable(logFile, $"INFLIGHT|{name}|{expectedHash}|{size}");

            string fullPath = Path.Combine(targetFolder, name);
            using (var fs = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                int pos = 0;
                int chunk = largeStream ? 48 * 1024 : 4096;
                while (pos < payload.Length)
                {
                    int toWrite = Math.Min(chunk, payload.Length - pos);
                    fs.Write(payload, pos, toWrite);
                    pos += toWrite;
                    if (largeStream)
                        Thread.Sleep(2);
                }
                fs.Flush(flushToDisk: true);
            }

            AppendLineDurable(logFile, $"COMMITTED|{name}|{expectedHash}|{size}");
            Thread.Sleep(2);
        }

        manager.TryLockVault(vaultId, force: true, out _);
        Console.WriteLine("DONE:WRITE");
        Console.Out.Flush();
        return 0;
    }

    public static byte[] GenerateDeterministicPayload(int seed, string name, int length)
    {
        byte[] result = new byte[length];
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes($"{seed}:{name}"));
        Span<byte> counter = stackalloc byte[36];
        key.CopyTo(counter);
        int offset = 0;
        int blockIndex = 0;
        while (offset < length)
        {
            BinaryPrimitives.WriteInt32LittleEndian(counter.Slice(32, 4), blockIndex++);
            byte[] block = SHA256.HashData(counter);
            int toCopy = Math.Min(block.Length, length - offset);
            block.AsSpan(0, toCopy).CopyTo(result.AsSpan(offset, toCopy));
            offset += toCopy;
        }
        return result;
    }

    private static void AppendLineDurable(string path, string line)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(line + Environment.NewLine);
        using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
        fs.Write(bytes, 0, bytes.Length);
        fs.Flush(flushToDisk: true);
    }
}

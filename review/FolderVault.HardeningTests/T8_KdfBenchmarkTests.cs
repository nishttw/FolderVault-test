using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using FolderVault.Crypto;
using FolderVault.Models;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

public sealed class T8_KdfBenchmarkTests
{
    private readonly ITestOutputHelper _out;

    public T8_KdfBenchmarkTests(ITestOutputHelper output) => _out = output;

    [Fact]
    public void T8_Argon2idCost_MeasureTimeMemoryAndGuessesPerSecond()
    {
        var meta = new VaultMetadata();
        byte[] pw = Encoding.UTF8.GetBytes("Benchmark#Password2026");
        byte[] salt = RandomNumberGenerator.GetBytes(VaultCrypto.SaltSizeBytes);

        // Warmup
        byte[] warmup = VaultCrypto.DeriveKek(pw, salt, meta.KdfMemoryKiB, meta.KdfIterations, meta.KdfParallelism);
        Assert.Equal(VaultCrypto.KeySizeBytes, warmup.Length);
        CryptographicOperations.ZeroMemory(warmup);

        const int runs = 5;
        long beforeWorkingSet = Process.GetCurrentProcess().WorkingSet64;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < runs; i++)
        {
            byte[] kek = VaultCrypto.DeriveKek(pw, salt, meta.KdfMemoryKiB, meta.KdfIterations, meta.KdfParallelism);
            Assert.Equal(VaultCrypto.KeySizeBytes, kek.Length);
            CryptographicOperations.ZeroMemory(kek);
        }
        sw.Stop();
        long afterWorkingSet = Process.GetCurrentProcess().WorkingSet64;

        double avgMs = sw.Elapsed.TotalMilliseconds / runs;
        double guessesPerSec = 1000.0 / avgMs;
        double configuredMiB = meta.KdfMemoryKiB / 1024.0;
        double workingSetMb = Math.Max(beforeWorkingSet, afterWorkingSet) / (1024.0 * 1024.0);

        Report.Line(_out,
            $"T8 Argon2id (m={meta.KdfMemoryKiB} KiB / {configuredMiB:F0} MiB, t={meta.KdfIterations}, p={meta.KdfParallelism}): " +
            $"avg={avgMs:F1} ms, workingSet={workingSetMb:F0} MB, estimated guesses per second on this machine = {guessesPerSec:F2}");

        Report.SectionTableRow("T8",
            $"| {meta.KdfAlgorithm} (m={configuredMiB:F0} MiB, t={meta.KdfIterations}, p={meta.KdfParallelism}) | {avgMs:F1} ms | {configuredMiB:F0} MiB (process WS {workingSetMb:F0} MB) | {guessesPerSec:F2} guesses/s |");
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FolderVault.Crypto;
using FolderVault.Models;
using FolderVault.Services;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

public sealed class T5_FuzzTests : IDisposable
{
    private enum MutationKind
    {
        BitFlip = 0,
        Truncate = 1,
        ZeroFill = 2,
        RandomBytes = 3,
        SwapOtherVault = 4
    }

    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;

    public T5_FuzzTests(ITestOutputHelper output)
    {
        _out = output;
        _sandbox = Path.Combine(Path.GetTempPath(), "FVHardeningT5_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_sandbox);
    }

    [Fact]
    public async Task T5_CorruptionFuzzing_AllArtifacts_SafeFailureAndNoSilentWrongPlaintext()
    {
        int seed = TestMode.GetSeed("FV_FUZZ_SEED", 20261128);
        var rng = new Random(seed);
        int casesPerTarget = TestMode.IsFull ? 200 : 20;

        Report.Line(_out, $"T5 start: mode={(TestMode.IsFull ? "full" : "quick")}, seed={seed}, casesPerTarget={casesPerTarget}");

        // Setup Vault A (with SettingsCommitted staged plaintext + valid vault.meta + manifest.enc + .bak + 3-chunk .fvb)
        string rootA = Path.Combine(_sandbox, "VaultA_Template");
        string appDataA = Path.Combine(rootA, "AppData");
        string folderA = Path.Combine(rootA, "DocsA");
        Directory.CreateDirectory(appDataA);
        Directory.CreateDirectory(folderA);

        byte[] payloadA = new byte[150_000]; // 3 chunks
        rng.NextBytes(payloadA);
        string shaA = Convert.ToHexString(SHA256.HashData(payloadA));
        File.WriteAllBytes(Path.Combine(folderA, "secret.bin"), payloadA);

        using (var mA = TestHelpers.NewManager(appDataA, rootA))
        {
            await Assert.ThrowsAsync<SimulatedPowerLossException>(() =>
                mA.ProtectFolderAsync(folderA, TestHelpers.DefaultPassword,
                    simulatePowerLossAfterPhase: ProtectionTransactionPhase.SettingsCommitted));
        }

        string stagedA = Directory.GetDirectories(rootA, "DocsA.fv_pending_delete_*").Single();
        string vaultIdA = stagedA.Split(".fv_pending_delete_").Last();
        string storeA = Path.Combine(appDataA, "Vaults", vaultIdA);

        // Ensure vault.meta.bak and manifest.enc.bak exist in Template A
        var metaA = VaultManager.LoadVaultMetadataWithRecovery(storeA);
        byte[] mkA = VaultCrypto.TryUnwrapMasterKey(TestHelpers.DefaultPassword, metaA)!;
        Assert.NotNull(mkA);
        byte[] manifestKeyA = VaultCrypto.DeriveManifestKey(mkA, vaultIdA);
        byte[] contentKeyA = VaultCrypto.DeriveContentRootKey(mkA, vaultIdA);
        VaultManager.SaveVaultMetadataAtomic(storeA, metaA, syncBackupToNewCommitted: true);
        var manifestA = VaultCrypto.LoadEncryptedManifest(Path.Combine(storeA, "manifest.enc"), manifestKeyA, vaultIdA);
        VaultCrypto.SaveEncryptedManifest(Path.Combine(storeA, "manifest.enc"), manifestA, manifestKeyA, vaultIdA);
        string blobRelA = Directory.GetFiles(Path.Combine(storeA, "blobs"), "*.fvb").Single();
        Guid blobIdA = Guid.Parse(Path.GetFileNameWithoutExtension(blobRelA));

        // Setup Vault B (completely separate vault for swap-in mutations)
        string rootB = Path.Combine(_sandbox, "VaultB_Template");
        string appDataB = Path.Combine(rootB, "AppData");
        string folderB = Path.Combine(rootB, "DocsB");
        Directory.CreateDirectory(appDataB);
        Directory.CreateDirectory(folderB);
        byte[] payloadB = new byte[150_000];
        rng.NextBytes(payloadB);
        File.WriteAllBytes(Path.Combine(folderB, "other.bin"), payloadB);
        byte[] pwB = Encoding.UTF8.GetBytes("OtherVault#2026");

        string vaultIdB;
        using (var mB = TestHelpers.NewManager(appDataB, rootB))
        {
            var vmB = await mB.ProtectFolderAsync(folderB, pwB);
            vaultIdB = vmB.VaultId;
        }
        string storeB = Path.Combine(appDataB, "Vaults", vaultIdB);
        var metaB = VaultManager.LoadVaultMetadataWithRecovery(storeB);
        VaultManager.SaveVaultMetadataAtomic(storeB, metaB, syncBackupToNewCommitted: true);
        byte[] mkB = VaultCrypto.TryUnwrapMasterKey(pwB, metaB)!;
        byte[] manifestKeyB = VaultCrypto.DeriveManifestKey(mkB, vaultIdB);
        byte[] contentKeyB = VaultCrypto.DeriveContentRootKey(mkB, vaultIdB);
        var manifestB = VaultCrypto.LoadEncryptedManifest(Path.Combine(storeB, "manifest.enc"), manifestKeyB, vaultIdB);
        VaultCrypto.SaveEncryptedManifest(Path.Combine(storeB, "manifest.enc"), manifestB, manifestKeyB, vaultIdB);
        string blobPathB = Directory.GetFiles(Path.Combine(storeB, "blobs"), "*.fvb").Single();

        // Pre-build a Vault B .wal file for WAL swap-in tests
        string walTemplateB = Path.Combine(_sandbox, "wal_B.wal");
        {
            string tempBlob = Path.Combine(_sandbox, "tmp_wal_B.fvb");
            Guid tempId = Guid.NewGuid();
            using var s = ChunkedFileStore.CreateNew(tempBlob, tempId, contentKeyB);
            try
            {
                s.Write(0, payloadB, deferWalCleanup: true, onAfterChunkApplied: idx =>
                {
                    if (idx == 0) throw new IOException("stop");
                });
            }
            catch (IOException) { }
            File.Copy(tempBlob + ".wal", walTemplateB, overwrite: true);
        }

        // Run fuzzing across all 7 targets
        await FuzzMetadataAsync("vault.meta", primaryTarget: true, casesPerTarget, rng, rootA, vaultIdA, Path.Combine(storeB, "vault.meta"), shaA);
        await FuzzMetadataAsync("vault.meta.bak", primaryTarget: false, casesPerTarget, rng, rootA, vaultIdA, Path.Combine(storeB, "vault.meta.bak"), shaA);
        await FuzzManifestAsync("manifest.enc", primaryTarget: true, casesPerTarget, rng, rootA, vaultIdA, Path.Combine(storeB, "manifest.enc"), manifestKeyA, shaA);
        await FuzzManifestAsync("manifest.enc.bak", primaryTarget: false, casesPerTarget, rng, rootA, vaultIdA, Path.Combine(storeB, "manifest.enc.bak"), manifestKeyA, shaA);
        await FuzzBlobAsync(".fvb header", headerOnly: true, casesPerTarget, rng, rootA, vaultIdA, blobIdA, contentKeyA, blobPathB, payloadA, shaA);
        await FuzzBlobAsync(".fvb chunk", headerOnly: false, casesPerTarget, rng, rootA, vaultIdA, blobIdA, contentKeyA, blobPathB, payloadA, shaA);
        FuzzWal("wal", casesPerTarget, rng, contentKeyA, walTemplateB);

        CryptographicOperations.ZeroMemory(mkA);
        CryptographicOperations.ZeroMemory(manifestKeyA);
        CryptographicOperations.ZeroMemory(contentKeyA);
        CryptographicOperations.ZeroMemory(mkB);
        CryptographicOperations.ZeroMemory(manifestKeyB);
        CryptographicOperations.ZeroMemory(contentKeyB);
    }

    private async Task FuzzMetadataAsync(
        string targetName,
        bool primaryTarget,
        int cases,
        Random rng,
        string templateRoot,
        string vaultId,
        string otherFile,
        string expectedPlainSha)
    {
        byte[] otherBytes = File.ReadAllBytes(otherFile);
        int rejectedOrNull = 0;

        for (int i = 0; i < cases; i++)
        {
            string work = Path.Combine(_sandbox, $"M_{(primaryTarget ? "pri" : "bak")}_{i}");
            CopyDirectory(templateRoot, work);
            try
            {
                string store = Path.Combine(work, "AppData", "Vaults", vaultId);
                string primary = Path.Combine(store, "vault.meta");
                string backup = Path.Combine(store, "vault.meta.bak");
                string target = primaryTarget ? primary : backup;

                if (primaryTarget)
                    File.Delete(backup); // isolate primary mutation
                else
                    File.Delete(primary); // force recovery to read .bak

                var kind = (MutationKind)(i % 5);
                byte[] mutated = ApplyMutation(File.ReadAllBytes(target), otherBytes, kind, rng, sliceStart: 0, sliceEndExclusive: null);
                File.WriteAllBytes(target, mutated);

                using var m = TestHelpers.NewManager(Path.Combine(work, "AppData"), work);
                var pending = Assert.Single(m.PendingRecoveries);
                Assert.True(pending.StagedDeleteExists, $"{targetName} case {i}: staged plaintext deleted at startup!");
                Assert.Equal(expectedPlainSha, TestHelpers.Sha256Hex(Path.Combine(pending.StagedDeletePath, "secret.bin")));

                bool ok = false;
                Exception? ex = await Record.ExceptionAsync(async () =>
                    ok = await m.CompletePendingPostCommitRecoveryAsync(pending, TestHelpers.DefaultPassword));

                if (ex == null)
                {
                    Assert.False(ok, $"{targetName} case {i} ({kind}): corrupted metadata unexpectedly unlocked!");
                    rejectedOrNull++;
                }
                else
                {
                    AssertClearExpectedException(ex, $"{targetName} case {i} ({kind})");
                    rejectedOrNull++;
                }

                // Staged plaintext must remain untouched after failed verification
                Assert.True(Directory.Exists(pending.StagedDeletePath), $"{targetName} case {i}: staged folder was deleted on error!");
                Assert.Equal(expectedPlainSha, TestHelpers.Sha256Hex(Path.Combine(pending.StagedDeletePath, "secret.bin")));
            }
            finally
            {
                TestHelpers.SafeDeleteDirectory(work);
            }
        }

        Report.Line(_out, $"T5 {targetName}: {rejectedOrNull}/{cases} mutations rejected safely; staged plaintext always preserved.");
        Report.SectionTableRow("T5", $"| {targetName} | {cases} (all 5 mutation types) | {rejectedOrNull}/{cases} rejected safely, staged intact | Pass |");
    }

    private async Task FuzzManifestAsync(
        string targetName,
        bool primaryTarget,
        int cases,
        Random rng,
        string templateRoot,
        string vaultId,
        string otherFile,
        byte[] manifestKey,
        string expectedPlainSha)
    {
        byte[] otherBytes = File.ReadAllBytes(otherFile);
        int rejected = 0;

        for (int i = 0; i < cases; i++)
        {
            string work = Path.Combine(_sandbox, $"Man_{(primaryTarget ? "pri" : "bak")}_{i}");
            CopyDirectory(templateRoot, work);
            try
            {
                string store = Path.Combine(work, "AppData", "Vaults", vaultId);
                string manifestPath = Path.Combine(store, "manifest.enc");
                string backupPath = manifestPath + ".bak";
                string target = primaryTarget ? manifestPath : backupPath;

                var kind = (MutationKind)(i % 5);
                byte[] mutated = ApplyMutation(File.ReadAllBytes(target), otherBytes, kind, rng, sliceStart: 0, sliceEndExclusive: null);
                File.WriteAllBytes(target, mutated);

                using var m = TestHelpers.NewManager(Path.Combine(work, "AppData"), work);
                var pending = Assert.Single(m.PendingRecoveries);
                Assert.True(pending.StagedDeleteExists, $"{targetName} case {i}: staged plaintext deleted at startup!");

                if (primaryTarget)
                {
                    // With .bak intact, LoadEncryptedManifest MUST raise ManifestRecoveryRequiredException without falling back silently
                    Exception? ex = await Record.ExceptionAsync(() =>
                        m.CompletePendingPostCommitRecoveryAsync(pending, TestHelpers.DefaultPassword));
                    Assert.NotNull(ex);
                    Assert.IsType<ManifestRecoveryRequiredException>(ex);
                    Assert.False(string.IsNullOrWhiteSpace(ex.Message));

                    // Also test with .bak removed -> must throw CryptographicException
                    File.Delete(backupPath);
                    Exception? exNoBak = await Record.ExceptionAsync(() =>
                        m.CompletePendingPostCommitRecoveryAsync(pending, TestHelpers.DefaultPassword));
                    Assert.NotNull(exNoBak);
                    AssertClearExpectedException(exNoBak, $"{targetName} no-bak case {i} ({kind})");
                }
                else
                {
                    // Mutated manifest.enc.bak -> RecoverManifestFromBackup MUST reject clearly
                    Exception? ex = Record.Exception(() =>
                        VaultCrypto.RecoverManifestFromBackup(manifestPath, manifestKey, vaultId));
                    Assert.NotNull(ex);
                    AssertClearExpectedException(ex, $"{targetName} case {i} ({kind})");
                }

                Assert.True(Directory.Exists(pending.StagedDeletePath), $"{targetName} case {i}: staged folder was deleted on error!");
                Assert.Equal(expectedPlainSha, TestHelpers.Sha256Hex(Path.Combine(pending.StagedDeletePath, "secret.bin")));
                rejected++;
            }
            finally
            {
                TestHelpers.SafeDeleteDirectory(work);
            }
        }

        Report.Line(_out, $"T5 {targetName}: {rejected}/{cases} mutations raised explicit errors; staged plaintext always preserved.");
        Report.SectionTableRow("T5", $"| {targetName} | {cases} (all 5 mutation types) | {rejected}/{cases} explicit error, staged intact | Pass |");
    }

    private async Task FuzzBlobAsync(
        string targetName,
        bool headerOnly,
        int cases,
        Random rng,
        string templateRoot,
        string vaultId,
        Guid blobId,
        byte[] contentKey,
        string otherBlobFile,
        byte[] expectedPlaintext,
        string expectedPlainSha)
    {
        byte[] otherBlobBytes = File.ReadAllBytes(otherBlobFile);
        int rejected = 0;

        for (int i = 0; i < cases; i++)
        {
            string work = Path.Combine(_sandbox, $"Blob_{(headerOnly ? "hdr" : "chk")}_{i}");
            CopyDirectory(templateRoot, work);
            try
            {
                string storeDir = Path.Combine(work, "AppData", "Vaults", vaultId);
                string blobPath = Path.Combine(storeDir, "blobs", blobId.ToString("N") + ".fvb");
                byte[] original = File.ReadAllBytes(blobPath);

                var kind = (MutationKind)(i % 5);
                byte[] mutated = headerOnly
                    ? ApplyMutation(original, otherBlobBytes, kind, rng, sliceStart: 0, sliceEndExclusive: ChunkedFileStore.HeaderSize)
                    : ApplyMutation(original, otherBlobBytes, kind, rng, sliceStart: ChunkedFileStore.HeaderSize, sliceEndExclusive: original.Length);
                File.WriteAllBytes(blobPath, mutated);

                // 1) Direct ChunkedFileStore check: must either throw clear expected exception OR return exact uncorrupted plaintext
                byte[]? readBuf = null;
                Exception? storeEx = Record.Exception(() =>
                {
                    using var s = ChunkedFileStore.OpenExisting(blobPath, blobId, contentKey, expectedManifestLength: expectedPlaintext.Length);
                    readBuf = new byte[s.LogicalLength];
                    int total = 0;
                    while (total < readBuf.Length)
                    {
                        int n = s.Read(total, readBuf.AsSpan(total));
                        if (n <= 0) break;
                        total += n;
                    }
                    if (total != expectedPlaintext.Length)
                        throw new CryptographicException("Incomplete read.");
                });

                if (storeEx == null)
                {
                    Assert.NotNull(readBuf);
                    Assert.True(readBuf!.SequenceEqual(expectedPlaintext),
                        $"{targetName} case {i} ({kind}): silently returned wrong plaintext!");
                }
                else
                {
                    AssertClearExpectedException(storeEx, $"{targetName} store case {i} ({kind})");
                }

                // 2) Full VaultManager startup + post-commit verification check on staged folder preservation
                if (i % 5 == 0 || storeEx != null)
                {
                    using var m = TestHelpers.NewManager(Path.Combine(work, "AppData"), work);
                    var pending = Assert.Single(m.PendingRecoveries);
                    if (storeEx != null)
                    {
                        Exception? vmEx = await Record.ExceptionAsync(() =>
                            m.CompletePendingPostCommitRecoveryAsync(pending, TestHelpers.DefaultPassword));
                        Assert.NotNull(vmEx);
                        AssertClearExpectedException(vmEx, $"{targetName} VM case {i} ({kind})");
                    }
                    Assert.True(Directory.Exists(pending.StagedDeletePath), $"{targetName} case {i}: staged folder deleted!");
                    Assert.Equal(expectedPlainSha, TestHelpers.Sha256Hex(Path.Combine(pending.StagedDeletePath, "secret.bin")));
                }

                rejected++;
            }
            finally
            {
                TestHelpers.SafeDeleteDirectory(work);
            }
        }

        Report.Line(_out, $"T5 {targetName}: {rejected}/{cases} mutations handled cleanly with zero silent wrong plaintext and staged preserved.");
        Report.SectionTableRow("T5", $"| {targetName} | {cases} (all 5 mutation types) | {rejected}/{cases} safe failure, no silent corruption | Pass |");
    }

    private void FuzzWal(
        string targetName,
        int cases,
        Random rng,
        byte[] contentKey,
        string otherWalFile)
    {
        byte[] otherWalBytes = File.ReadAllBytes(otherWalFile);
        byte[] committedV1 = new byte[100_000];
        byte[] pendingV2 = new byte[150_000];
        rng.NextBytes(committedV1);
        rng.NextBytes(pendingV2);
        string shaV1 = Convert.ToHexString(SHA256.HashData(committedV1));
        string shaV2 = Convert.ToHexString(SHA256.HashData(pendingV2));

        // Build clean template blob at V1 + valid active FVTX WAL for V2
        Guid blobId = Guid.NewGuid();
        string templateBlob = Path.Combine(_sandbox, "wal_tmpl.fvb");
        string templateWal = templateBlob + ".wal";
        using (var s = ChunkedFileStore.CreateNew(templateBlob, blobId, contentKey))
        {
            s.Write(0, committedV1);
            s.Flush();
        }
        byte[] cleanBlobBytes = File.ReadAllBytes(templateBlob);
        string walTemplateFile = Path.Combine(_sandbox, "wal_A_valid.wal");
        using (var s = ChunkedFileStore.OpenExisting(templateBlob, blobId, contentKey))
        {
            try
            {
                s.Write(0, pendingV2, deferWalCleanup: true, onAfterChunkApplied: idx =>
                {
                    if (idx == 0) throw new IOException("capture wal");
                });
            }
            catch (IOException) { }
        }
        byte[] validWalBytes = File.ReadAllBytes(templateWal);
        File.Copy(templateWal, walTemplateFile, overwrite: true);

        int safeCases = 0;
        for (int i = 0; i < cases; i++)
        {
            string caseBlob = Path.Combine(_sandbox, $"wal_case_{i}.fvb");
            string caseWal = caseBlob + ".wal";
            try
            {
                File.WriteAllBytes(caseBlob, cleanBlobBytes);
                var kind = (MutationKind)(i % 5);
                byte[] mutatedWal = ApplyMutation(validWalBytes, otherWalBytes, kind, rng, sliceStart: 0, sliceEndExclusive: null);
                File.WriteAllBytes(caseWal, mutatedWal);

                byte[]? readData = null;
                Exception? ex = Record.Exception(() =>
                {
                    using var recovered = ChunkedFileStore.OpenExisting(caseBlob, blobId, contentKey, expectedManifestLength: null);
                    readData = new byte[recovered.LogicalLength];
                    int total = 0;
                    while (total < readData.Length)
                    {
                        int n = recovered.Read(total, readData.AsSpan(total));
                        if (n <= 0) break;
                        total += n;
                    }
                    if (total != readData.Length)
                        throw new CryptographicException("Incomplete read.");
                });

                if (ex == null)
                {
                    Assert.NotNull(readData);
                    string actualSha = Convert.ToHexString(SHA256.HashData(readData!));
                    Assert.True(actualSha == shaV1 || actualSha == shaV2,
                        $"WAL case {i} ({kind}): silently returned unexpected plaintext (len={readData!.Length})!");
                }
                else
                {
                    AssertClearExpectedException(ex, $"WAL case {i} ({kind})");
                }
                safeCases++;
            }
            finally
            {
                try { if (File.Exists(caseBlob)) File.Delete(caseBlob); } catch { }
                try { if (File.Exists(caseWal)) File.Delete(caseWal); } catch { }
            }
        }

        Report.Line(_out, $"T5 .{targetName}: {safeCases}/{cases} mutations rejected invalid WAL or recovered clean V1/V2 without silent corruption.");
        Report.SectionTableRow("T5", $"| .{targetName} | {cases} (all 5 mutation types) | {safeCases}/{cases} safe, zero silent corruption | Pass |");
    }

    private static byte[] ApplyMutation(
        byte[] original,
        byte[] otherFile,
        MutationKind kind,
        Random rng,
        int sliceStart,
        int? sliceEndExclusive)
    {
        int end = Math.Min(original.Length, sliceEndExclusive ?? original.Length);
        if (end <= sliceStart) end = original.Length;

        switch (kind)
        {
            case MutationKind.BitFlip:
            {
                byte[] copy = (byte[])original.Clone();
                int flips = rng.Next(1, 5);
                for (int f = 0; f < flips; f++)
                {
                    int pos = rng.Next(sliceStart, end);
                    copy[pos] ^= (byte)(1 << rng.Next(0, 8));
                }
                return copy;
            }
            case MutationKind.Truncate:
            {
                int newLen = rng.Next(4) switch
                {
                    0 => 0,
                    1 => Math.Min(original.Length - 1, Math.Max(1, sliceStart + 1)),
                    2 => Math.Max(0, (sliceStart + end) / 2),
                    _ => Math.Max(0, end - 1)
                };
                byte[] copy = new byte[newLen];
                Buffer.BlockCopy(original, 0, copy, 0, Math.Min(newLen, original.Length));
                return copy;
            }
            case MutationKind.ZeroFill:
            {
                byte[] copy = (byte[])original.Clone();
                int len = rng.Next(1, Math.Max(2, end - sliceStart + 1));
                int pos = rng.Next(sliceStart, Math.Max(sliceStart + 1, end - len + 1));
                Array.Clear(copy, pos, Math.Min(len, copy.Length - pos));
                return copy;
            }
            case MutationKind.RandomBytes:
            {
                byte[] copy = (byte[])original.Clone();
                int len = rng.Next(1, Math.Max(2, end - sliceStart + 1));
                int pos = rng.Next(sliceStart, Math.Max(sliceStart + 1, end - len + 1));
                rng.NextBytes(copy.AsSpan(pos, Math.Min(len, copy.Length - pos)));
                return copy;
            }
            case MutationKind.SwapOtherVault:
            default:
            {
                if (sliceStart == 0 && sliceEndExclusive == null)
                    return (byte[])otherFile.Clone();

                byte[] copy = (byte[])original.Clone();
                int copyLen = Math.Min(end - sliceStart, Math.Max(0, otherFile.Length - sliceStart));
                if (copyLen > 0)
                    Buffer.BlockCopy(otherFile, sliceStart, copy, sliceStart, copyLen);
                return copy;
            }
        }
    }

    private static void AssertClearExpectedException(Exception ex, string context)
    {
        bool allowed = ex is CryptographicException
            or InvalidDataException
            or IOException
            or JsonException
            or InvalidOperationException;

        Assert.True(allowed,
            $"{context}: unexpected exception type {ex.GetType().FullName}: {ex.Message}");
        Assert.False(string.IsNullOrWhiteSpace(ex.Message) || ex.Message.Length < 8,
            $"{context}: unclear error message '{ex.Message}'.");
    }

    private static void CopyDirectory(string sourceDir, string destDir)
    {
        Directory.CreateDirectory(destDir);
        foreach (string dir in Directory.EnumerateDirectories(sourceDir, "*", SearchOption.AllDirectories))
            Directory.CreateDirectory(Path.Combine(destDir, Path.GetRelativePath(sourceDir, dir)));
        foreach (string file in Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
            File.Copy(file, Path.Combine(destDir, Path.GetRelativePath(sourceDir, file)), overwrite: true);
    }

    public void Dispose() => TestHelpers.SafeDeleteDirectory(_sandbox);
}

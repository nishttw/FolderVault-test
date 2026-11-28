using System.Security.Cryptography;
using System.Text;
using FolderVault.FileSystem;
using FolderVault.Services;
using Xunit;
using Xunit.Abstractions;

namespace FolderVault.HardeningTests;

public sealed class T3_PathAndRenameTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly string _sandbox;
    private readonly string _appData;

    public T3_PathAndRenameTests(ITestOutputHelper output)
    {
        _out = output;
        _sandbox = Path.Combine(Path.GetTempPath(), "FVHardeningT3_" + Guid.NewGuid().ToString("N"));
        _appData = Path.Combine(_sandbox, "AppData");
        Directory.CreateDirectory(_appData);
    }

    [Fact]
    public async Task T3_UnicodeEmojiAndSpaces_ProtectUnlockAndUnprotect_WorkCleanly()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string folder = Path.Combine(_sandbox, "यूनिकोड फ़ोल्डर 🔒");
        Directory.CreateDirectory(folder);

        string sub = Path.Combine(folder, "दस्तावेज़ 2026 📁 with spaces");
        Directory.CreateDirectory(sub);

        var files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["नमस्ते दुनिया.txt"] = Encoding.UTF8.GetBytes("Hindi content नमस्ते"),
            [Path.Combine("दस्तावेज़ 2026 📁 with spaces", "file with spaces 🚀.bin")] = new byte[70_000]
        };
        new Random(301).NextBytes(files[Path.Combine("दस्तावेज़ 2026 📁 with spaces", "file with spaces 🚀.bin")]);

        var expectedSha = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (rel, data) in files)
        {
            File.WriteAllBytes(Path.Combine(folder, rel), data);
            expectedSha[rel] = Convert.ToHexString(SHA256.HashData(data));
        }

        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(folder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        foreach (var (rel, sha) in expectedSha)
        {
            string p = Path.Combine(folder, rel);
            Assert.True(File.Exists(p), $"Missing Unicode file inside unlocked vault: {rel}");
            Assert.Equal(sha, TestHelpers.Sha256Hex(p));
        }

        // Also create a new Hindi + emoji + spaces file while unlocked
        string extraRel = Path.Combine("दस्तावेज़ 2026 📁 with spaces", "नया दस्तावेज़ ✨.txt");
        byte[] extraData = Encoding.UTF8.GetBytes("Created inside unlocked vault ✅");
        File.WriteAllBytes(Path.Combine(folder, extraRel), extraData);
        expectedSha[extraRel] = Convert.ToHexString(SHA256.HashData(extraData));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        var (ok, _) = await m.UnprotectVaultAsync(vm.VaultId, TestHelpers.DefaultPassword);
        Assert.True(ok);

        foreach (var (rel, sha) in expectedSha)
        {
            string p = Path.Combine(folder, rel);
            Assert.True(File.Exists(p), $"Missing Unicode file after unprotect: {rel}");
            Assert.Equal(sha, TestHelpers.Sha256Hex(p));
        }

        Report.Line(_out, "T3 Unicode/emoji/spaces: protect, unlocked create, and unprotect preserved all names and bytes.");
        Report.SectionTableRow("T3", "| Unicode, Hindi, emoji & spaces | Protect + unlock + create + unprotect | All names & SHA-256 preserved | Pass |");
    }

    [Fact]
    public async Task T3_LongPathOver300Chars_And50LevelsDeep_WorkCleanly()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string folder = Path.Combine(_sandbox, "LongDeepVault");
        Directory.CreateDirectory(folder);

        // 300+ char path (each component <= 80 chars)
        string longSeg = new string('a', 75);
        string longDir = Path.Combine(folder, longSeg + "1", longSeg + "2", longSeg + "3", longSeg + "4");
        Directory.CreateDirectory(longDir);
        string longFile = Path.Combine(longDir, "long_path_payload_file.txt");
        Assert.True(longFile.Length > 320, $"Expected >300 char path, got {longFile.Length}");
        byte[] longData = Encoding.UTF8.GetBytes("Long path payload >300 chars");
        File.WriteAllBytes(longFile, longData);
        string longSha = Convert.ToHexString(SHA256.HashData(longData));

        // 50 levels deep
        string deepDir = folder;
        for (int level = 1; level <= 50; level++)
            deepDir = Path.Combine(deepDir, $"d{level:D2}");
        Directory.CreateDirectory(deepDir);
        string deepFile = Path.Combine(deepDir, "leaf.txt");
        byte[] deepData = Encoding.UTF8.GetBytes("50 levels deep payload");
        File.WriteAllBytes(deepFile, deepData);
        string deepSha = Convert.ToHexString(SHA256.HashData(deepData));

        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(folder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        Assert.True(File.Exists(longFile), "300+ char path missing in unlocked vault.");
        Assert.Equal(longSha, TestHelpers.Sha256Hex(longFile));
        Assert.True(File.Exists(deepFile), "50-deep file missing in unlocked vault.");
        Assert.Equal(deepSha, TestHelpers.Sha256Hex(deepFile));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        var (ok, _) = await m.UnprotectVaultAsync(vm.VaultId, TestHelpers.DefaultPassword);
        Assert.True(ok);

        Assert.Equal(longSha, TestHelpers.Sha256Hex(longFile));
        Assert.Equal(deepSha, TestHelpers.Sha256Hex(deepFile));

        Report.Line(_out, $"T3 Long path ({longFile.Length} chars) and 50-level deep tree: preserved across protect/unlock/unprotect.");
        Report.SectionTableRow("T3", $"| Long path ({longFile.Length} chars) & 50-deep | Protect + unlock + unprotect | Exact paths & SHA-256 preserved | Pass |");
    }

    [Fact]
    public async Task T3_CaseOnlyRename_PreservesNewCasingAcrossRemount()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string folder = Path.Combine(_sandbox, "CaseRenameVault");
        Directory.CreateDirectory(folder);
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(folder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        string lower = Path.Combine(folder, "a.txt");
        string upper = Path.Combine(folder, "A.txt");
        File.WriteAllText(lower, "case-only-payload");

        File.Move(lower, upper);

        string[] names = Directory.GetFiles(folder).Select(Path.GetFileName).ToArray()!;
        Assert.Single(names);
        Assert.Equal("A.txt", names[0]);
        Assert.Equal("case-only-payload", File.ReadAllText(upper));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        string[] namesAfter = Directory.GetFiles(folder).Select(Path.GetFileName).ToArray()!;
        Assert.Single(namesAfter);
        Assert.Equal("A.txt", namesAfter[0]);
        Assert.Equal("case-only-payload", File.ReadAllText(upper));
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        Report.Line(_out, "T3 Case-only rename (a.txt -> A.txt): preserved exact casing across remount.");
        Report.SectionTableRow("T3", "| Case-only rename (a.txt -> A.txt) | File.Move + remount | Single entry with A.txt casing | Pass |");
    }

    [Fact]
    public async Task T3_RenameFolderWithOpenFile_LeavesTreeConsistent()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string folder = Path.Combine(_sandbox, "OpenDirRenameVault");
        Directory.CreateDirectory(folder);
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(folder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        string srcDir = Path.Combine(folder, "OpenDir");
        string dstDir = Path.Combine(folder, "RenamedDir");
        Directory.CreateDirectory(srcDir);
        string fileInSrc = Path.Combine(srcDir, "held.txt");
        File.WriteAllText(fileInSrc, "held-content");

        bool renamedWhileOpen = false;
        using (var openHandle = new FileStream(fileInSrc, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            try
            {
                Directory.Move(srcDir, dstDir);
                renamedWhileOpen = true;
            }
            catch (IOException)
            {
                renamedWhileOpen = false;
            }
            catch (UnauthorizedAccessException)
            {
                renamedWhileOpen = false;
            }
        }

        string activeFile = renamedWhileOpen ? Path.Combine(dstDir, "held.txt") : fileInSrc;
        Assert.True(File.Exists(activeFile), "File disappeared after directory rename attempt with open handle.");
        Assert.Equal("held-content", File.ReadAllText(activeFile));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        Assert.True(File.Exists(activeFile), "File disappeared after remount.");
        Assert.Equal("held-content", File.ReadAllText(activeFile));
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        Report.Line(_out, $"T3 Rename folder with open file: renamedWhileOpen={renamedWhileOpen}, tree & data remained intact.");
        Report.SectionTableRow("T3", $"| Rename folder with open file | renamedWhileOpen={renamedWhileOpen} | Tree & content intact across remount | Pass |");
    }

    [Fact]
    public async Task T3_MoveFolderIntoOwnSubfolder_IsRefusedAndDoesNotCorruptTree()
    {
        Assert.True(VaultMountManager.IsWinFspInstalled(out _), "WinFsp is not installed.");

        string folder = Path.Combine(_sandbox, "SelfMoveVault");
        Directory.CreateDirectory(folder);
        using var m = TestHelpers.NewManager(_appData, _sandbox);
        var vm = await m.ProtectFolderAsync(folder, TestHelpers.DefaultPassword);
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));

        string parent = Path.Combine(folder, "Parent");
        string sub = Path.Combine(parent, "Sub");
        Directory.CreateDirectory(sub);
        string rootFile = Path.Combine(parent, "root.txt");
        string innerFile = Path.Combine(sub, "inner.txt");
        File.WriteAllText(rootFile, "root-keep");
        File.WriteAllText(innerFile, "inner-keep");

        string badDest1 = Path.Combine(parent, "MovedIntoSelf");
        string badDest2 = Path.Combine(sub, "MovedIntoSub");

        var ex1 = Record.Exception(() => Directory.Move(parent, badDest1));
        Assert.NotNull(ex1);
        Assert.True(ex1 is IOException or UnauthorizedAccessException, $"Unexpected exception type: {ex1.GetType().Name}");

        var ex2 = Record.Exception(() => Directory.Move(parent, badDest2));
        Assert.NotNull(ex2);
        Assert.True(ex2 is IOException or UnauthorizedAccessException, $"Unexpected exception type: {ex2.GetType().Name}");

        Assert.True(Directory.Exists(parent));
        Assert.True(Directory.Exists(sub));
        Assert.Equal("root-keep", File.ReadAllText(rootFile));
        Assert.Equal("inner-keep", File.ReadAllText(innerFile));

        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));
        Assert.True(await m.UnlockVaultAsync(vm.VaultId, TestHelpers.DefaultPassword, openInExplorer: false));
        Assert.True(Directory.Exists(parent));
        Assert.True(Directory.Exists(sub));
        Assert.Equal("root-keep", File.ReadAllText(rootFile));
        Assert.Equal("inner-keep", File.ReadAllText(innerFile));
        Assert.Equal(LockAttemptResult.Locked, m.TryLockVault(vm.VaultId, force: false, out _));

        Report.Line(_out, "T3 Move folder into own subfolder: refused cleanly and tree remained intact across remount.");
        Report.SectionTableRow("T3", "| Move folder into own subfolder | Directory.Move(Parent -> Parent\\Sub\\...) | Refused; tree uncorrupted | Pass |");
    }

    public void Dispose() => TestHelpers.SafeDeleteDirectory(_sandbox);
}

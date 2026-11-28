"""
FolderVault v2.4 Supplementary Source-Invariant & XML Verifier.
Note: This script is supplementary ONLY; actual runtime recovery safety MUST be
verified by executing the C# xUnit suite (`dotnet test`) on Windows 11.
"""
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_v2_4_source_invariants():
    vm_src = (ROOT / "src/FolderVault/Services/VaultManager.cs").read_text()
    mw_src = (ROOT / "src/FolderVault/UI/MainWindow.xaml.cs").read_text()
    it_src = (ROOT / "tests/FolderVault.Tests/VaultIntegrationTests.cs").read_text()
    bat_src = (ROOT / "build.bat").read_text()

    # Issue #1: Presence-only check removed; startup recovery NEVER auto-deletes staged folder
    assert "TryRecoverMetadataAndManifestPresence" not in vm_src, "Presence-only check must be completely removed!"
    recover_block = vm_src.split("private void RecoverProtectionTransaction")[1].split("public async Task<bool> CompletePendingPostCommitRecoveryAsync")[0]
    assert "DeleteDirectoryRecursive" not in recover_block, "Startup recovery must NEVER auto-delete StagedDeletePath!"
    assert "VerifyCommittedVaultCryptographically" in vm_src
    assert "CompletePendingPostCommitRecoveryAsync" in vm_src and "CompletePendingPostCommitRecoveryAsync" in mw_src

    # Issue #2: Malformed .ptxn.json is quarantined (not deleted) and staged directories scanned
    assert "HandleCorruptedTransactionJournal" in vm_src
    assert "RecoveryQuarantine" in vm_src
    assert "FindMatchingStagedDirectory" in vm_src
    assert "RestoreStagedFolderFromRecovery" in vm_src

    # All 8 required C# xUnit regression tests present
    required_tests = [
        "StartupRecovery_NeverDeletesStagedPlaintextWithoutFullCryptographicVerification",
        "SettingsCommitted_ValidVaultWithPassword_VerifiesAllChunksAndDeletesStagedPlaintext",
        "SettingsCommitted_CorruptedManifest_PreservesStagedPlaintextAndFailsVerification",
        "SettingsCommitted_TamperedEncryptedBlob_PreservesStagedPlaintextAndFailsVerification",
        "SettingsCommitted_InvalidVaultMetadata_PreservesStagedPlaintextAndFailsVerification",
        "SettingsCommitted_MissingManifestAndBackup_PreservesStagedPlaintextAndFailsVerification",
        "CorruptedTransactionJournal_TruncatedFile_IsQuarantinedNotDeleted_AndDetectsStagedFolder",
        "CorruptedTransactionJournal_MalformedJson_IsQuarantinedNotDeleted_AndRestoresStagedPlaintextSafely",
    ]
    for t in required_tests:
        assert t in it_src, f"Missing required C# regression test: {t}"

    assert "verify_v2_4_spec.py" in bat_src and "dotnet test" in bat_src

    for xml_rel in [
        "src/FolderVault/FolderVault.csproj",
        "src/FolderVault/App.xaml",
        "src/FolderVault/UI/MainWindow.xaml",
        "src/FolderVault/UI/PasswordDialog.xaml",
        "tests/FolderVault.Tests/FolderVault.Tests.csproj",
    ]:
        ET.parse(ROOT / xml_rel)

    print(f"[PASS] v2.4 source invariants, all {len(required_tests)} required C# regression test definitions, build.bat wiring, and XML/XAML verified.")


if __name__ == "__main__":
    test_v2_4_source_invariants()

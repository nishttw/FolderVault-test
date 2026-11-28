# FolderVault v2.4: off-PC test

Runs FolderVault v2.4 on a throwaway GitHub Windows machine instead of a personal PC.

- `FolderVault_v2.4/`: the original source, unmodified, as unpacked from `FolderVault-v2.4-Windows11.zip`.
- `review/FolderVault.ReviewTests/`: extra tests (P1–P8) for the problems found in a code review. A failing review test means the problem was reproduced.
- `.github/workflows/test.yml`: installs WinFsp, runs the original `build.bat` steps one by one, then the review tests, and writes a summary on the run page.

Results: the **Actions** tab → latest run → summary at the bottom, or the `foldervault-test-results` download.

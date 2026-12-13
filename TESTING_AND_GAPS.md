# Missing Items, Known Risks & Verification Checklist (`wi-fi_delector`)

This checklist tracks everything that is currently **untested on real hardware**, **out of sync**, or **known to have platform caveats** so we can verify and close each item systematically.

---

## 1. Git & CI Hygiene *(Do First)*

- [ ] **Commit and push current changes**: The restructure (`windows/`, `linux/`, `start.cmd`, `start.sh`), new features, and all 3 security/memory-hardening rounds are currently uncommitted in the working tree.
- [ ] **Verify GitHub Actions CI**: Confirm [.github/workflows/ci.yml](.github/workflows/ci.yml) passes on both `ubuntu-latest` (23 Linux tests) and `windows-latest` (92 Windows tests) after pushing.

```powershell
git status -s
git add -A
git commit -m "Restructure cross-platform layout, add diagnostics/presets/watch, harden security and memory bounds"
git push
```

---

## 2. Windows Elevated (Administrator) Hardware Tests

All standard-user features are verified live on your Realtek RTL8852AE adapter, but **none of the Administrator driver-mutation paths have run elevated yet**.

Run these in an **Administrator PowerShell / Windows Terminal** inside the repo root:

- [ ] **Test `--roaming` + automatic backup**:
  ```powershell
  .\start.cmd --roaming medium
  .\start.cmd --status
  ```
  *Expected:* Adapter restarts cleanly, backup JSON is created in `%LOCALAPPDATA%\WifiBandPicker\<guid>.json`, and `--status` shows `Driver Roaming: 3. Medium` (or equivalent).
- [ ] **Test `--restore` (rollback to backed-up state)**:
  ```powershell
  .\start.cmd --restore
  .\start.cmd --status
  ```
  *Expected:* Restores your prior driver roaming setting and reconnects Wi-Fi normally.
- [ ] **Test `--mode PreferBand` (permanent adapter-wide preference)**:
  ```powershell
  .\start.cmd --ssid "Airtel_Global stay pg 3rd floor" --band "5 GHz" --mode PreferBand
  ```
  *Expected:* Updates `Preferred Band`, backs up prior value, reconnects and verifies `5 GHz`.
- [ ] **Test `--mode BandOnly` (strict adapter-wide band lock)**:
  ```powershell
  .\start.cmd --ssid "Airtel_Global stay pg 3rd floor" --band "5 GHz" --mode BandOnly
  ```
  *Expected:* Locks adapter to `5 GHz` only, reconnects and verifies.
- [ ] **Test `--reset-defaults` & `--doctor`**:
  ```powershell
  .\start.cmd --reset-defaults
  .\start.cmd --doctor
  ```
  *Expected:* Re-enables `2.4G Wireless Mode`, resets `Roaming Aggressiveness` from `6. Highest` to driver default, and `--doctor` reports `overall: OK`.

---

## 3. Windows Shortcut & Multi-Environment Gaps

- [ ] **Double-click `windows/wi-fi_delector.lnk` in Explorer**: Untested since moving into `windows/` and stripping PII ExtraData blocks (`0xA0000003` / `0xA0000009`). Verify it opens CMD, launches `Run-WifiBandPicker.cmd`, and pauses at exit.
- [ ] **Run `windows/Create-DesktopShortcut.cmd`**: Verify the generated Desktop shortcut launches cleanly and points to `windows\Run-WifiBandPicker.cmd`.
- [ ] **PowerShell 7 (`pwsh.exe`) compatibility**: All local runs so far used Windows PowerShell 5.1. Test:
  ```powershell
  pwsh -NoProfile -ExecutionPolicy Bypass -File ".\windows\tests\Run-WindowsTests.ps1"
  pwsh -NoProfile -ExecutionPolicy Bypass -File ".\windows\Select-WifiBand.ps1" -Status -Json
  ```
- [ ] **Broader Windows matrix** *(when other machines are available)*: Windows 10 + Intel (`AX200`/`AX210`/`BE200`), MediaTek, Qualcomm, and Broadcom Wi-Fi drivers.

---

## 4. Linux Real-Hardware Tests & Known `nmcli` Bugs to Fix

Linux has only been tested with mocked `nmcli` and `--demo` in WSL2—not on native Linux Wi-Fi hardware.

### Known Code Risks to Fix Before/During Native Linux Testing
- [ ] **Fix or remove Linux `--roaming`**: `NetworkManagerBackend.set_roaming()` attempts `nmcli con modify ... 802-11-wireless.bgscan`, which standard NetworkManager does not expose as an `nmcli` property (it will error cleanly, but likely never succeeds on real distros). Either remove `--roaming` on Linux / mark it Windows-only, or implement a verified mechanism.
- [ ] **Fix new secured Wi-Fi profile creation (`create_profile`)**: On some NetworkManager versions, `nmcli con add type wifi ... wifi-sec.key-mgmt wpa-psk` fails if `wifi-sec.psk` is not supplied in the same command (before `nmcli con edit id <name>` runs). Test on native Linux and fix if rejected (e.g., via `nmcli dev wifi connect ... --ask` or a `0600` keyfile / stdin flow without putting the passphrase on `argv`).

### Native Linux Hardware Verification (Ubuntu / Fedora / Arch)
- [ ] Standard user read-only & session connect:
  ```bash
  ./start.sh --doctor --json
  ./start.sh --status --json
  ./start.sh --scan-only
  ./start.sh --watch --interval 2 --count 3
  ./start.sh --ssid "<YourWiFi>" --band "5 GHz" --mode BssidOnly
  ```
- [ ] Root (`sudo`) permanent policy & rollback:
  ```bash
  sudo ./start.sh --ssid "<YourWiFi>" --band "5 GHz" --mode PreferBand
  sudo ./start.sh --ssid "<YourWiFi>" --band "5 GHz" --mode BandOnly
  sudo ./start.sh --restore
  sudo ./start.sh --reset-defaults
  ```
- [ ] Installer & uninstaller check:
  ```bash
  ./linux/install.sh
  wifi-band-picker --status
  ```

---

## 5. Documentation & CLI Polish

- [ ] **Update `windows/README.md`**: Add all newer flags (`-Status`, `-Watch`, `-Doctor`, `-Json`, `-AutoBest`, `-Roaming`, `-SavePreset` / `-ApplyPresets` / `-ListPresets` / `-DeletePreset`) and document `Invoke-Launcher.ps1`.
- [ ] **Update `linux/README.md`**: Sync with all newer flags and remove any stale references.
- [ ] **Remove stale `windows/WifiBandPicker-README.txt`**: Duplicates older pre-upgrade instructions now covered by `windows/README.md`.
- [ ] **Add `--version` (`-Version`) flag**: Print a consistent version string across `start.cmd`, `start.sh`, Windows, and Linux.
- [ ] **Add `linux/uninstall.sh`**: Companion script to cleanly remove what `linux/install.sh` installs (with optional `--purge` for presets/backups).

---

## 6. Deferred *(Out of Scope for Now)*

- [ ] **macOS edition (`macos/`)**: Deferred per user request.
- [ ] **Non-NetworkManager Linux backends (`iwd` / `wpa_cli`)**: Optional future enhancement for minimal Arch/Alpine/SteamOS installs.
- [ ] **Event-driven auto-preset daemon / Task Scheduler hook**: Optional future enhancement.

# Missing Items, Known Risks & Verification Checklist (`wi-fi_delector`)

This checklist tracks everything that is currently **untested on real hardware**, **out of sync**, or **known to have platform caveats** so we can verify and close each item systematically.

---

## 1. Git & CI Hygiene *(Do First)*

- [x] **Commit current changes locally** *(done — push whenever ready)*
- [ ] **Push & verify GitHub Actions CI**: Push to GitHub and confirm [.github/workflows/ci.yml](.github/workflows/ci.yml) passes on `ubuntu-latest` and `windows-latest`.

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

### Known Code Risks — Fixed
- [x] **Fix Linux `--roaming`**: Updated `NetworkManagerBackend.set_roaming()` to honestly report that NetworkManager (`nmcli`) does not expose a driver roaming-aggressiveness knob and guide users to `--mode PreferBand` / `--mode BandOnly`.
- [x] **Fix new secured Wi-Fi profile creation (`create_profile`)**: Updated `NetworkManagerBackend.create_profile()` to set both `802-11-wireless-security.key-mgmt` and `802-11-wireless-security.psk` atomically inside `nmcli con edit id <name>` stdin (never on `argv`, never rejected by `nmcli con add` for missing PSK).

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

## 5. Documentation & CLI Polish *(Completed)*

- [x] **Update `windows/README.md`**: Added all newer flags and documented `Invoke-Launcher.ps1`.
- [x] **Update `linux/README.md`**: Synced with all newer flags, `uninstall.sh`, and `--roaming` note.
- [x] **Remove stale `windows/WifiBandPicker-README.txt`**: Removed duplicate legacy text file.
- [x] **Add `--version` (`-Version`) flag**: Prints `wi-fi_delector v1.0.0 (Windows|Linux)` across `start.cmd`, `start.sh`, Windows, and Linux.
- [x] **Add `linux/uninstall.sh`**: Companion uninstaller with `--purge` support, verified end-to-end in WSL.

---

## 6. Deferred *(Out of Scope for Now)*

- [ ] **macOS edition (`macos/`)**: Deferred per user request.
- [ ] **Non-NetworkManager Linux backends (`iwd` / `wpa_cli`)**: Optional future enhancement for minimal Arch/Alpine/SteamOS installs.
- [ ] **Event-driven auto-preset daemon / Task Scheduler hook**: Optional future enhancement.

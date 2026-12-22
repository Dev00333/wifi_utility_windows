# Wi-Fi Band Picker (`wi-fi_delector`) — Windows Edition

A portable, zero-dependency, location-independent Windows 10 & 11 utility to scan Wi-Fi networks, inspect frequency bands (2.4, 5, 6, and 60 GHz), channels, and Wi-Fi generations (Wi-Fi 4/5/6/6E/7), monitor roaming live, diagnose adapter health, manage per-SSID band presets, and lock or prefer a specific Wi-Fi band.

Works in Windows PowerShell 5.1, PowerShell 7, and Windows Terminal across Intel, Realtek, MediaTek, Qualcomm, and Broadcom adapters using native `System32\wlanapi.dll` (pinned with `DllImportSearchPath.System32`).

## Quick Start

Clone the repository into **any folder** on your PC and run it directly:

- From the repository root (recommended — accepts both POSIX `--flag` and PowerShell `-Flag` syntax):
  ```powershell
  .\start.cmd
  ```
- Or from this `windows/` folder:
  - **`Run-WifiBandPicker.cmd`** (double-click or CLI launcher)
  - **`wi-fi_delector.lnk`** (portable relative Windows shortcut)
  - Direct PowerShell:
    ```powershell
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\Select-WifiBand.ps1"
    ```
- *(Optional)* Double-click **`Create-DesktopShortcut.cmd`** to create a `wi-fi_delector` shortcut on your Desktop pointing to your local clone.

## Files in `windows/`

- `Select-WifiBand.ps1` — Core Windows WLAN utility (`WifiPicker.NativeV9` P/Invoke + driver policy manager)
- `Invoke-Launcher.ps1` — Safe argument translator invoked by `start.cmd` and `start.sh` (Windows target)
- `Run-WifiBandPicker.cmd` — Portable local launcher
- `Create-DesktopShortcut.cmd` — Generates a Desktop shortcut pointing to your clone
- `wi-fi_delector.lnk` — Portable relative shortcut (PII/tracking blocks scrubbed)
- `tests/Run-WindowsTests.ps1` — Automated unit, security, and memory-safety test suite

## Role-Based Access (Strict RBAC)

- **Standard User (non-elevated terminal):** `--status`, `--scan-only`, `--watch`, `--doctor`, `--json`, `--auto-best`, preset management, DPAPI-encrypted profile creation, and session BSSID pinning (`BssidOnly`). Admin-only commands (`PreferBand`, `BandOnly`, `--roaming`, `--restore`, `--reset-defaults`) are strictly blocked and never trigger UAC prompts.
- **Administrator (elevated terminal):** Full access to permanent adapter-wide band fixing (`PreferBand` / `BandOnly`), `--roaming`, `--restore`, `--reset-defaults`, and automatic Windows service/adapter activation.

## Command-Line Flags

```powershell
# Print version
.\start.cmd --version

# Live connection status (band, channel, Wi-Fi generation, BSSID, RSSI, RX/TX Mbps)
.\start.cmd --status
.\start.cmd --status --json

# Read-only scan (with channels, PHY generation, optional JSON)
.\start.cmd --scan-only
.\start.cmd --scan-only --json

# Live signal & roaming monitor (detects band/BSSID roaming)
.\start.cmd --watch --interval 2 --count 10

# Read-only Wi-Fi health diagnostics
.\start.cmd --doctor --json

# Auto-select best band/AP (prefers 6 GHz -> 5 GHz -> 2.4 GHz above --min-signal)
.\start.cmd --ssid "YourWiFi" --auto-best --min-signal 55

# Per-SSID band presets
.\start.cmd --save-preset --ssid "YourWiFi" --band "5 GHz"
.\start.cmd --list-presets --json
.\start.cmd --apply-presets
.\start.cmd --delete-preset "YourWiFi"

# Direct session connect (standard user)
.\start.cmd --ssid "YourWiFi" --band "5 GHz" --mode BssidOnly

# Driver roaming control, restore & reset (Administrator)
.\start.cmd --roaming medium
.\start.cmd --restore
.\start.cmd --reset-defaults
```

## Running Tests

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\windows\tests\Run-WindowsTests.ps1"
```

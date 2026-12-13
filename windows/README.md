# Wi-Fi Band Picker (`wi-fi_delector`) — Windows Edition

A portable, location-independent Windows 10 & 11 utility to scan Wi-Fi networks, inspect available frequency bands (2.4, 5, 6, and 60 GHz), connect with DPAPI-encrypted profiles, and lock or prefer a specific Wi-Fi band. Works in Windows PowerShell 5.1, PowerShell 7, and Windows Terminal across Intel, Realtek, MediaTek, Qualcomm, and Broadcom adapters.

## Quick Start

You can clone the repository into **any folder** on your device and run it directly:

- From the repository root:
  ```powershell
  .\start.cmd
  ```
- Or from this `windows/` folder using any of:
  - **`Run-WifiBandPicker.cmd`** (double-click or CLI launcher)
  - **`wi-fi_delector.lnk`** (portable relative Windows shortcut)
  - Direct PowerShell:
    ```powershell
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\Select-WifiBand.ps1"
    ```
- *(Optional)* Double-click **`Create-DesktopShortcut.cmd`** to create a `wi-fi_delector` shortcut on your Desktop pointing to your local clone's location.

## Role-Based Access

- **Standard User (non-elevated terminal):** Can scan networks, enter & DPAPI-encrypt Wi-Fi passwords in memory, view available bands, and connect in session-only mode (`BssidOnly`). Admin-only commands (`PreferBand`, `BandOnly`, `-Restore`, `-ResetDefaults`) are strictly disabled and will not trigger UAC prompts.
- **Administrator (elevated terminal):** Full access to all commands, including permanent adapter-wide band fixing (`PreferBand` / `BandOnly`), `-Restore`, `-ResetDefaults`, and automatic Windows service/adapter activation.

## Automatic Prerequisite Activation

On startup, `Select-WifiBand.ps1` automatically checks and prepares what Windows needs:
- Clears Mark-of-the-Web (`Zone.Identifier`) for the script if downloaded/copied.
- Ensures the WLAN AutoConfig service (`WlanSvc`) is running (auto-starts when elevated).
- Enables user-level Location permission for Wi-Fi scanning (and system-wide Location + Geolocation service when elevated), required on Windows 11 24H2+.
- Re-enables disabled Wi-Fi adapters when elevated.
- Gracefully falls back to session BSSID/profile connect if an adapter lacks advanced driver band properties.

## Command-Line Flags

```powershell
# Read-only scan
.\Run-WifiBandPicker.cmd -ScanOnly

# Direct non-interactive connect
.\Run-WifiBandPicker.cmd -Ssid "YourWiFi" -Band "5 GHz" -Mode BssidOnly

# Restore backed-up adapter settings (Administrator)
.\Run-WifiBandPicker.cmd -Restore

# Reset band & roaming settings to driver defaults (Administrator)
.\Run-WifiBandPicker.cmd -ResetDefaults
```

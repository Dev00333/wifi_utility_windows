# Wi-Fi Band Picker (`wi-fi_delector`) — Universal Windows Edition

A portable Windows 10 & 11 utility to scan Wi-Fi networks, inspect available frequency bands (2.4, 5, 6, and 60 GHz), connect with DPAPI-encrypted profiles, and lock or prefer a specific Wi-Fi band. Works in Windows PowerShell 5.1, PowerShell 7, and Windows Terminal across Intel, Realtek, MediaTek, Qualcomm, and Broadcom adapters.

## Quick Start

1. Clone the repository on any Windows 10/11 PC:
   ```powershell
   git clone https://github.com/Dev00333/wifi_utility_windows.git
   cd wifi_utility_windows
   ```
2. Run it directly using either:
   - **`wi-fi_delector.lnk`** (portable Windows shortcut inside this folder)
   - **`Run-WifiBandPicker.cmd`** (double-click launcher)
   - Or from PowerShell:
     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\Select-WifiBand.ps1"
     ```
3. *(Optional)* Double-click **`Create-DesktopShortcut.cmd`** to place a `wi-fi_delector` shortcut on your Desktop pointing to your local clone.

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

## Workflow

1. Scans and lists available Wi-Fi networks with `[Saved]` or `[New]` status, observed bands (2.4, 5, 6, 60 GHz), security type, and signal strength.
2. Select the Wi-Fi network you want to connect to.
3. Saved networks reuse their existing encrypted Windows profile automatically. For new secured networks, enter the password (masked input) — Windows WLAN AutoConfig encrypts it in memory with DPAPI before storing (never written in plaintext to disk).
4. Displays available bands for that network so you can pick the band/AP to fix to.
5. Choose session BSSID lock (no admin required) or permanent band preference / band-only lock (admin).
6. Connects and verifies the active SSID, band, BSSID, signal %, and RX/TX link rates.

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

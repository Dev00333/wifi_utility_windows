Wi-Fi Band Picker (wi-fi_delector) - Universal Windows Edition
Works on Windows 10 & 11 in Windows PowerShell, PowerShell 7, or Windows Terminal.

How to Run (Any Windows 11 PC, Role-Based Access)
-------------------------------------------------
1. Copy the entire "wi-fi_delector" folder to any Windows 11 laptop.
2. Double-click "Run-WifiBandPicker.cmd" (or the "wi-fi_delector" shortcut on your Desktop).
   - Standard User (non-elevated terminal): Can scan networks, enter & DPAPI-encrypt
     Wi-Fi passwords, view available bands, and connect in session-only mode (BssidOnly).
     Admin-only commands (PreferBand, BandOnly, -Restore, -ResetDefaults) are strictly
     disabled and will NOT trigger UAC prompts from a non-admin terminal.
   - Administrator (elevated Admin terminal): Full access to all commands including
     permanent adapter-wide band fixing (PreferBand / BandOnly), -Restore, -ResetDefaults,
     and automatic system service activation.
3. Or run directly from any PowerShell / Windows Terminal window:
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\Select-WifiBand.ps1"

Automatic Prerequisite Activation
---------------------------------
On startup, Select-WifiBand.ps1 automatically checks and activates what Windows needs:
- Clears Mark-of-the-Web (Zone.Identifier) if copied/downloaded to a new PC.
- Ensures WLAN AutoConfig service (WlanSvc) is running (auto-starts when elevated).
- Enables user-level Location permission for Wi-Fi scanning (and system-wide
  Location + Geolocation service when elevated), which Windows 11 24H2+ requires.
- Re-enables disabled Wi-Fi adapters when elevated.
- Gracefully falls back to session BSSID/profile connect if a PC lacks
  NetAdapter advanced driver properties.

Workflow
--------
1. Scans and lists available Wi-Fi networks with [Saved] or [New] status,
   observed bands (2.4, 5, 6, 60 GHz), security type, and signal strength.
2. Select the Wi-Fi network you want to connect to.
3. Saved networks reuse their existing encrypted Windows profile automatically.
   For new secured networks, enter the password (hidden input) — Windows WLAN
   AutoConfig encrypts it in memory with DPAPI before storing (no plaintext on disk).
4. Displays available bands for that network so you can pick the band to fix to.
5. Choose session BSSID lock (no admin required) or permanent band preference /
   band-only lock (works across Intel, Realtek, MediaTek, Qualcomm, Broadcom; admin).
6. Connects and verifies the active SSID, band, BSSID, signal %, and RX/TX rates.

Useful Command-Line Flags
-------------------------
  Read-only scan:
    .\Run-WifiBandPicker.cmd -ScanOnly

  Direct connect:
    .\Run-WifiBandPicker.cmd -Ssid "YourWiFi" -Band "5 GHz" -Mode BssidOnly

  Restore backed-up adapter settings (Administrator):
    .\Run-WifiBandPicker.cmd -Restore

  Reset band & roaming settings to driver defaults (Administrator):
    .\Run-WifiBandPicker.cmd -ResetDefaults

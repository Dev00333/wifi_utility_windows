# Wi-Fi Band Picker (`wi-fi_delector`)

A cross-platform, zero-dependency, location-independent Wi-Fi utility for **Windows 10/11** and **Linux** to scan Wi-Fi networks, inspect frequency bands (2.4, 5, 6, and 60 GHz), channels, and Wi-Fi generations, monitor roaming live, diagnose adapter health, manage per-SSID band presets, and prefer or lock a specific Wi-Fi band — with strict standard-user vs. Administrator/root RBAC.

Clone this repository into **any folder** on any machine and run it immediately with zero hardcoded paths.

## Project Structure

```text
wi-fi_delector/
├── start.cmd                        # Windows launcher (double-click, CMD, PowerShell)
├── start.sh                         # OS-detecting launcher (Linux, WSL, Git Bash/MSYS2)
├── .github/workflows/ci.yml         # Cross-platform CI (Windows + Linux tests)
├── windows/                         # Windows 10/11 edition (native wlanapi.dll + PowerShell)
│   ├── Select-WifiBand.ps1
│   ├── Invoke-Launcher.ps1
│   ├── Run-WifiBandPicker.cmd
│   ├── Create-DesktopShortcut.cmd
│   ├── wi-fi_delector.lnk
│   ├── README.md
│   └── tests/
│       └── Run-WindowsTests.ps1
└── linux/                           # Linux edition (Python 3.8+ stdlib + NetworkManager nmcli)
    ├── wifi-band-picker
    ├── wifi_band_picker.py
    ├── install.sh
    ├── README.md
    └── tests/
        └── test_wifi_band_picker.py
```

## Quick Start (Any Folder, Any OS)

```bash
git clone https://github.com/Dev00333/wifi_utility_windows.git
cd wifi_utility_windows
```

- **Windows (PowerShell, CMD, or Explorer double-click):** `.\start.cmd`
- **Linux, WSL, or Git Bash / MSYS2:** `chmod +x start.sh && ./start.sh`

## Features & Common CLI Flags

Both `start.cmd` and `start.sh` accept the same cross-platform flags:

```bash
# Live connection status (band, channel, Wi-Fi generation, BSSID, RSSI, RX/TX Mbps)
./start.sh --status
.\start.cmd --status

# Read-only Wi-Fi scan (with channels, PHY generation, and optional --json)
./start.sh --scan-only --json
.\start.cmd --scan-only --json

# Real-time signal & roaming monitor (detects live band/BSSID roaming)
./start.sh --watch --interval 2
.\start.cmd --watch --interval 2 --count 10

# Adapter & OS health diagnostics (WlanSvc/NM, Location, rfkill, disabled bands, roaming)
./start.sh --doctor --json
.\start.cmd --doctor --json

# Auto-select best band/AP (prefers 6 GHz -> 5 GHz -> 2.4 GHz above --min-signal)
./start.sh --ssid "YourWiFi" --auto-best --min-signal 55
.\start.cmd --ssid "YourWiFi" --auto-best --min-signal 55

# Per-SSID saved band presets
./start.sh --save-preset --ssid "YourWiFi" --band "5 GHz"
./start.sh --list-presets --json
./start.sh --apply-presets
./start.sh --delete-preset "YourWiFi"

# Roaming aggressiveness control (Administrator / sudo)
.\start.cmd --roaming medium
sudo ./start.sh --roaming medium

# Permanent band preference / strict lock & rollback (Administrator / sudo)
.\start.cmd --ssid "YourWiFi" --band "5 GHz" --mode PreferBand
.\start.cmd --restore
.\start.cmd --reset-defaults
```

## Role-Based Access (Strict RBAC)

- **Standard User (non-elevated / non-root):** `--scan-only`, `--status`, `--watch`, `--doctor`, `--json`, `--auto-best`, preset management, and session BSSID pinning (`--mode BssidOnly`). Elevated commands (`PreferBand`, `BandOnly`, `--roaming`, `--restore`, `--reset-defaults`) are strictly blocked and never trigger silent UAC or `sudo` prompts.
- **Administrator / Root (`sudo`):** Full access to permanent band policies, roaming aggressiveness tuning, backup restore, driver/profile default resets, and automatic service/radio activation.

## Platform Documentation

- **Windows:** [`windows/README.md`](windows/README.md)
- **Linux:** [`linux/README.md`](linux/README.md)

# Wi-Fi Band Picker (`wi-fi_delector`)

A zero-dependency, location-independent Wi-Fi utility for **Windows 10/11** and **Linux** to inspect frequency bands (`2.4`, `5`, `6`, and `60 GHz`), channels, and Wi-Fi generations, monitor roaming live, diagnose adapter health, manage per-SSID band presets, and prefer or lock a specific Wi-Fi band — with strict Standard User vs. Administrator/root role-based access control (RBAC).

Clone into **any folder** on any Windows or Linux machine and run immediately with zero hardcoded paths or external packages.

---

## Key Features

- **Cross-Platform & Location-Independent:** Single root launcher (`start.cmd` on Windows, `start.sh` on Linux/WSL/Git Bash) that auto-detects the OS and resolves paths dynamically.
- **Zero External Dependencies:** Uses native `System32\wlanapi.dll` + PowerShell 5.1/7 on Windows and Python 3.8+ standard library (`python3 -Es`) + NetworkManager (`nmcli`) on Linux. Zero outbound network calls.
- **Live Status & Diagnostics:** View active SSID, band, IEEE 802.11 channel, Wi-Fi generation (`Wi-Fi 4/5/6/6E/7`), BSSID, RSSI (dBm), signal %, negotiated RX/TX Mbps (`--status`), and run read-only adapter/OS health checks (`--doctor`).
- **Real-Time Roaming Monitor:** Continuously track signal and link rates and highlight live band or BSSID roaming transitions (`--watch`).
- **Smart Auto-Selection & Presets:** Automatically pick the best band (`6 GHz → 5 GHz → 2.4 GHz`) above a signal threshold (`--auto-best`) and save/apply per-SSID band presets (`--save-preset`, `--apply-presets`).
- **Strict RBAC & Safe Rollback:** Standard users can scan, monitor, manage presets, and pin BSSIDs for the current session (`BssidOnly`) without triggering UAC or `sudo`. Permanent band policies (`PreferBand`, `BandOnly`), driver roaming control (`--roaming`), `--restore`, and `--reset-defaults` require an elevated Admin/root terminal and automatically back up prior settings before any change.
- **Hardened Security & Bounded Memory:** In-memory Windows DPAPI / `nmcli` stdin credential handling (never plaintext on disk or in process `argv`), `DllImportSearchPath.System32`, pinned root `PATH`, ANSI/C1/BiDi terminal sanitization, atomic `0600` / reparse-point-safe file I/O, and strict memory caps on unmanaged buffers, XML, state files, and subprocess output.

---

## Project Structure

```text
wi-fi_delector/
├── start.cmd                        # Windows launcher (Explorer double-click, CMD, PowerShell)
├── start.sh                         # OS-detecting launcher (Linux, WSL, Git Bash / MSYS2)
├── .github/workflows/ci.yml         # Cross-platform CI (Windows + Linux test suites)
├── windows/                         # Windows 10/11 edition (wlanapi.dll + PowerShell)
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
    ├── uninstall.sh
    ├── README.md
    └── tests/
        └── test_wifi_band_picker.py
```

---

## Quick Start

```bash
git clone https://github.com/Dev00333/wifi_utility_windows.git
cd wifi_utility_windows
```

- **Windows (PowerShell, CMD, or double-click):**
  ```powershell
  .\start.cmd
  ```
- **Linux, WSL, or Git Bash / MSYS2:**
  ```bash
  chmod +x start.sh
  ./start.sh
  ```

---

## Command Reference

Both `start.cmd` and `start.sh` accept the same cross-platform flags (Windows also accepts native PowerShell flags like `-Status`, `-ScanOnly`, `-Restore`):

| Command | Role | Description |
| :--- | :---: | :--- |
| `--status [--json]` | User | Show active SSID, band, channel, PHY generation, BSSID, RSSI, and RX/TX Mbps |
| `--scan-only [--json]` | User | Read-only scan of visible Wi-Fi networks, bands, channels, and signal strength |
| `--watch [--interval S] [--count N] [--json]` | User | Live signal & roaming monitor (alerts on band/BSSID changes) |
| `--doctor [--json]` | User | Read-only health check (WLAN/NM service, Location permission, `rfkill`, disabled bands, roaming) |
| `--ssid <name> --band <band> --mode BssidOnly` | User | Connect and pin to a specific band/BSSID for the current session |
| `--ssid <name> --auto-best [--min-signal N]` | User | Auto-select the best band (`6 → 5 → 2.4 GHz`) meeting `--min-signal` (default `55%`) |
| `--save-preset --ssid <name> --band <band>` | User | Save a per-SSID preferred band preset |
| `--list-presets [--json]` / `--delete-preset <ssid>` | User | List or remove saved presets |
| `--apply-presets` | User / Admin | Match visible networks against saved presets and connect |
| `--ssid <name> --band <band> --mode PreferBand` | **Admin / Root** | Permanently prefer a band (fallback allowed; original state backed up) |
| `--ssid <name> --band <band> --mode BandOnly` | **Admin / Root** | Permanently lock to a single band (strict; original state backed up) |
| `--roaming <lowest\|low\|medium\|high\|highest\|default>` | **Admin (Win)** | Tune Windows Wi-Fi adapter roaming aggressiveness (backed up & restorable) |
| `--restore` | **Admin / Root** | Restore original backed-up adapter/profile settings |
| `--reset-defaults` | **Admin / Root** | Reset band and roaming overrides back to driver/profile defaults |
| `--demo` | User *(Linux)* | Run with simulated Wi-Fi hardware (for WSL2 or CI without a Wi-Fi card) |
| `--version` / `--help` | User | Print version (`v1.0.0`) or usage help |

---

## Running Automated Tests

- **Windows (93 unit, security & memory-safety tests):**
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\windows\tests\Run-WindowsTests.ps1"
  ```
- **Linux / WSL (24 unit, security & memory-safety tests):**
  ```bash
  cd linux && python3 -Es -m unittest discover -s tests -v
  ```

---

## Platform Guides

- **Windows Edition:** [`windows/README.md`](windows/README.md)
- **Linux Edition:** [`linux/README.md`](linux/README.md)

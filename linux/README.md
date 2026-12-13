# Wi-Fi Band Picker (`wifi-band-picker`) — Linux Edition

A zero-dependency Linux utility (Python 3.8+ standard library only, invoked with `python3 -Es`) to scan Wi-Fi networks, inspect frequency bands (2.4, 5, 6, and 60 GHz) and channels, monitor live roaming, run Wi-Fi health diagnostics, manage per-SSID band presets, connect securely, and prefer or lock a specific Wi-Fi band on Linux distributions using NetworkManager (`nmcli`).

Works across Ubuntu, Debian, Fedora, Arch, Linux Mint, Pop!_OS, openSUSE, Kali, and other NetworkManager-based distros.

## Quick Start

Clone the repository into **any folder** on your Linux machine and run it from either the repository root (`./start.sh`) or this `linux/` folder:

```bash
# From the repository root (auto-detects Linux)
./start.sh

# Or directly from the linux/ folder
cd linux
chmod +x wifi-band-picker install.sh uninstall.sh wifi_band_picker.py
./wifi-band-picker

# Optional install to ~/.local/bin (standard user) or /usr/local/bin (root)
./install.sh
sudo ./install.sh

# Uninstall (add --purge to also remove presets/backups)
./uninstall.sh
./uninstall.sh --purge
```

## Role-Based Access (Strict RBAC)

- **Standard User (non-root):** `--status`, `--scan-only`, `--watch`, `--doctor`, `--json`, `--auto-best`, preset management, secure profile creation, and session BSSID pinning (`--mode BssidOnly`). Root-only actions (`PreferBand`, `BandOnly`, `--restore`, `--reset-defaults`) are strictly blocked and never silently invoke `sudo`.
- **Root / Administrator (`sudo`):** Full access to permanent profile band preferences (`--mode PreferBand`), strict band/BSSID locks (`--mode BandOnly`), `--restore`, `--reset-defaults`, automatic `rfkill unblock wifi`, NetworkManager startup, and radio activation (with pinned trusted `PATH` and `0600` atomic backups).

> **Note on `--roaming`:** NetworkManager (`nmcli`) does not expose a driver roaming-aggressiveness knob on Linux. Use `sudo ./start.sh --ssid <name> --band <band> --mode PreferBand` or `--mode BandOnly` to prevent unwanted band roaming.

## Command-Line Flags

```bash
# Print version
./start.sh --version

# Live connection status (band, channel, BSSID, signal, RX/TX Mbps)
./start.sh --status
./start.sh --status --json

# Read-only scan (with channels and optional JSON)
./start.sh --scan-only
./start.sh --scan-only --json

# Live signal & roaming monitor
./start.sh --watch --interval 2 --count 10

# Read-only Wi-Fi health diagnostics
./start.sh --doctor --json

# Auto-select best band/AP (prefers 6 GHz -> 5 GHz -> 2.4 GHz above --min-signal)
./start.sh --ssid "YourWiFi" --auto-best --min-signal 55

# Per-SSID band presets
./start.sh --save-preset --ssid "YourWiFi" --band "5 GHz"
./start.sh --list-presets --json
./start.sh --apply-presets
./start.sh --delete-preset "YourWiFi"

# Direct session connect (standard user)
./start.sh --ssid "YourWiFi" --band "5 GHz" --mode BssidOnly

# Permanent band preference / strict lock & rollback (root)
sudo ./start.sh --ssid "YourWiFi" --band "5 GHz" --mode PreferBand
sudo ./start.sh --ssid "YourWiFi" --band "5 GHz" --mode BandOnly
sudo ./start.sh --restore
sudo ./start.sh --reset-defaults

# Test full workflow in WSL2 or CI without Wi-Fi hardware
./start.sh --demo --scan-only --json
./start.sh --demo --status --json
./start.sh --demo --ssid "Office-WiFi" --auto-best
```

## Running Tests (WSL2 / Native Linux)

```bash
cd linux
python3 -Es -m unittest discover -s tests -v
```

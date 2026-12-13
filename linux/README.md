# Wi-Fi Band Picker (`wifi-band-picker`) — Linux Edition

A zero-dependency Linux utility (Python 3.8+ standard library only) to scan Wi-Fi networks, inspect available frequency bands (2.4, 5, 6, and 60 GHz), connect securely, and prefer or lock a specific Wi-Fi band on Linux distributions using NetworkManager (`nmcli`).

Works across Ubuntu, Debian, Fedora, Arch, Linux Mint, Pop!_OS, openSUSE, Kali, and other Linux distros.

## Quick Start

You can clone the repository into **any folder** on your Linux machine and run it from either the repository root (`./start.sh`) or this `linux/` folder:

```bash
# From the repository root (auto-detects Linux)
./start.sh

# Or directly from the linux/ folder
cd linux
chmod +x wifi-band-picker install.sh wifi_band_picker.py

# Run directly
./wifi-band-picker

# Or install to ~/.local/bin (standard user) or /usr/local/bin (with sudo)
./install.sh
sudo ./install.sh
```

## Role-Based Access (Strict RBAC)

- **Standard User (non-root):** Can run `--scan-only`, view saved vs new networks, connect securely to networks, and pin to a specific band's BSSID for the current session (`--mode BssidOnly`). Root-only actions (`PreferBand`, `BandOnly`, `--restore`, `--reset-defaults`) are strictly blocked and will never silently invoke `sudo`.
- **Root / Administrator (`sudo`):** Full access to all features, including permanent profile band preferences (`--mode PreferBand`), strict band/BSSID locks (`--mode BandOnly`), `--restore`, `--reset-defaults`, automatic `rfkill unblock wifi`, NetworkManager service startup, and radio activation.

## Command-Line Flags

```bash
# Read-only scan
./wifi-band-picker --scan-only

# Direct non-interactive connect (session BSSID pin, standard user)
./wifi-band-picker --ssid "YourWiFi" --band "5 GHz" --mode BssidOnly

# Permanent band preference (root)
sudo ./wifi-band-picker --ssid "YourWiFi" --band "5 GHz" --mode PreferBand

# Permanent strict band/BSSID lock (root)
sudo ./wifi-band-picker --ssid "YourWiFi" --band "5 GHz" --mode BandOnly

# Restore backed-up profile settings (root)
sudo ./wifi-band-picker --restore

# Reset profile band/BSSID overrides to defaults (root)
sudo ./wifi-band-picker --reset-defaults

# Test full workflow in WSL2 or CI without Wi-Fi hardware
./wifi-band-picker --demo --scan-only
./wifi-band-picker --demo --ssid "Office-WiFi" --band "5" --mode BssidOnly
```

## Running on WSL2

WSL2 uses a virtualized Ethernet adapter and does not directly expose Windows Wi-Fi hardware unless a USB Wi-Fi adapter is attached via `usbipd-win`. Use `--demo` to test all CLI workflows in WSL2, and run the automated test suite with:

```bash
python3 -m unittest discover -s tests -v
```

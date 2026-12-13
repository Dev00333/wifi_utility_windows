#!/usr/bin/env bash
set -euo pipefail

# Universal OS-detecting startup script for Wi-Fi Band Picker (wi-fi_delector).
# Location-independent: run from any directory regardless of where the repo is cloned.

SOURCE="${BASH_SOURCE[0]}"
MAX_LINKS=40
HOPS=0
while [ -L "$SOURCE" ]; do
    HOPS=$((HOPS + 1))
    if [ "$HOPS" -gt "$MAX_LINKS" ]; then
        echo "Error: Too many symbolic link levels resolving '${BASH_SOURCE[0]}'." >&2
        exit 1
    fi
    DIR="$(cd -P "$(dirname -- "$SOURCE")" >/dev/null 2>&1 && pwd)"
    SOURCE="$(readlink "$SOURCE")"
    [[ "$SOURCE" != /* ]] && SOURCE="$DIR/$SOURCE"
done
ROOT_DIR="$(cd -P "$(dirname -- "$SOURCE")" >/dev/null 2>&1 && pwd)"

TARGET_OS=""
FORWARD_ARGS=()

show_help() {
    cat <<'EOF'
Wi-Fi Band Picker (wi-fi_delector) — Cross-Platform Launcher

Usage:
  ./start.sh [options]

Launcher options:
  --os <linux|windows>   Override automatic OS detection
  -V, --version          Print version information and exit
  -h, --help             Show launcher help

Common flags (supported on both Linux and Windows):
  --scan-only            Read-only Wi-Fi scan
  --status               Show current Wi-Fi band, channel, BSSID, and link rates
  --watch                Live signal & roaming monitor (--interval S --count N)
  --doctor               Run read-only Wi-Fi health & prerequisite diagnostics
  --json                 Machine-readable JSON output (scan/status/doctor/presets)
  --auto-best            Auto-select best band/AP (6 -> 5 -> 2.4 GHz; --min-signal N)
  --roaming <level>      Set roaming aggressiveness: lowest|low|medium|high|highest|default (Admin/root)
  --save-preset          Save SSID band preference (--ssid + --band)
  --apply-presets        Match visible Wi-Fi networks against saved presets and connect
  --list-presets         List saved SSID band presets
  --delete-preset <ssid> Delete a saved SSID preset
  --ssid <name>          Target Wi-Fi SSID
  --ssid-hex <hex>       Target SSID in hexadecimal
  --band <band>          Target band (e.g. "2.4 GHz", "5 GHz", "6 GHz")
  --mode <mode>          BssidOnly | PreferBand | BandOnly
  --restore              Restore backed-up settings (Admin / root only)
  --reset-defaults       Reset band/roaming settings to defaults (Admin / root only)

Linux simulator flag:
  --demo                 Run with simulated Wi-Fi hardware (for WSL2/CI)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --os)
            if [ "$#" -lt 2 ]; then
                echo "Error: --os requires a value (linux or windows)." >&2
                exit 2
            fi
            TARGET_OS="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
            shift 2
            ;;
        --os=*)
            TARGET_OS="$(printf '%s' "${1#--os=}" | tr '[:upper:]' '[:lower:]')"
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        --)
            shift
            while [ "$#" -gt 0 ]; do
                FORWARD_ARGS+=("$1")
                shift
            done
            ;;
        *)
            FORWARD_ARGS+=("$1")
            shift
            ;;
    esac
done

detect_os() {
    local uname_s
    uname_s="$(uname -s 2>/dev/null || echo unknown)"
    case "$uname_s" in
        Linux*)
            echo "linux"
            ;;
        MINGW*|MSYS*|CYGWIN*)
            echo "windows"
            ;;
        *)
            echo "unknown:$uname_s"
            ;;
    esac
}

if [ -z "$TARGET_OS" ]; then
    TARGET_OS="$(detect_os)"
fi

case "$TARGET_OS" in
    linux)
        LINUX_SCRIPT="${ROOT_DIR}/linux/wifi_band_picker.py"
        if [ ! -f "$LINUX_SCRIPT" ]; then
            echo "Error: Linux entry point not found at '${LINUX_SCRIPT}'." >&2
            exit 1
        fi
        if ! command -v python3 >/dev/null 2>&1; then
            echo "Error: python3 is required to run the Linux edition." >&2
            exit 1
        fi
        if [ "${#FORWARD_ARGS[@]}" -gt 0 ]; then
            exec python3 -Es "$LINUX_SCRIPT" "${FORWARD_ARGS[@]}"
        else
            exec python3 -Es "$LINUX_SCRIPT"
        fi
        ;;
    windows)
        WIN_LAUNCHER_POSIX="${ROOT_DIR}/windows/Invoke-Launcher.ps1"
        if [ ! -f "$WIN_LAUNCHER_POSIX" ]; then
            echo "Error: Windows launcher not found at '${WIN_LAUNCHER_POSIX}'." >&2
            exit 1
        fi

        if command -v cygpath >/dev/null 2>&1; then
            WIN_LAUNCHER="$(cygpath -w "$WIN_LAUNCHER_POSIX")"
        elif command -v wslpath >/dev/null 2>&1; then
            WIN_LAUNCHER="$(wslpath -w "$WIN_LAUNCHER_POSIX")"
        else
            WIN_LAUNCHER="$WIN_LAUNCHER_POSIX"
        fi

        PS_EXE=""
        if command -v powershell.exe >/dev/null 2>&1; then
            PS_EXE="powershell.exe"
        elif command -v pwsh.exe >/dev/null 2>&1; then
            PS_EXE="pwsh.exe"
        elif command -v pwsh >/dev/null 2>&1; then
            PS_EXE="pwsh"
        else
            echo "Error: PowerShell (powershell.exe or pwsh) was not found in PATH." >&2
            exit 1
        fi

        if [ "${#FORWARD_ARGS[@]}" -gt 0 ]; then
            exec "$PS_EXE" -NoProfile -ExecutionPolicy Bypass -File "$WIN_LAUNCHER" "${FORWARD_ARGS[@]}"
        else
            exec "$PS_EXE" -NoProfile -ExecutionPolicy Bypass -File "$WIN_LAUNCHER"
        fi
        ;;
    *)
        echo "Unsupported OS: '${TARGET_OS}'. Currently supported: Windows 10/11 (windows/) and Linux (linux/)." >&2
        exit 1
        ;;
esac

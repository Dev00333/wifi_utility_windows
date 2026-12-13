#!/usr/bin/env bash
set -euo pipefail

PURGE=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        -h|--help)
            echo "Usage: ./uninstall.sh [--purge]"
            echo "  --purge  Also remove saved presets and backup files."
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

if [[ "${EUID}" -eq 0 ]]; then
    LIB_DIR="/usr/local/lib/wifi-band-picker"
    BIN_FILE="/usr/local/bin/wifi-band-picker"
    DATA_DIR="/var/lib/wifi-band-picker"
    CFG_DIR=""
else
    LIB_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/wifi-band-picker-app"
    BIN_FILE="${HOME}/.local/bin/wifi-band-picker"
    DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/wifi-band-picker"
    CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/wifi-band-picker"
fi

removed=0
if [[ -e "${BIN_FILE}" || -L "${BIN_FILE}" ]]; then
    rm -f "${BIN_FILE}"
    echo "Removed ${BIN_FILE}"
    removed=1
fi
if [[ -d "${LIB_DIR}" ]]; then
    rm -rf "${LIB_DIR}"
    echo "Removed ${LIB_DIR}"
    removed=1
fi

if [[ "${PURGE}" -eq 1 ]]; then
    if [[ -n "${DATA_DIR}" && -d "${DATA_DIR}" ]]; then
        rm -rf "${DATA_DIR}"
        echo "Purged ${DATA_DIR}"
        removed=1
    fi
    if [[ -n "${CFG_DIR}" && -d "${CFG_DIR}" ]]; then
        rm -rf "${CFG_DIR}"
        echo "Purged ${CFG_DIR}"
        removed=1
    fi
fi

if [[ "${removed}" -eq 0 ]]; then
    echo "wifi-band-picker was not installed in this scope."
fi

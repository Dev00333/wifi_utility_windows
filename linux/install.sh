#!/usr/bin/env bash
set -euo pipefail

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
SCRIPT_DIR="$(cd -P "$(dirname -- "$SOURCE")" >/dev/null 2>&1 && pwd)"

if [[ "${EUID}" -eq 0 ]]; then
    LIB_DIR="/usr/local/lib/wifi-band-picker"
    BIN_DIR="/usr/local/bin"
else
    LIB_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/wifi-band-picker-app"
    BIN_DIR="${HOME}/.local/bin"
fi

mkdir -p "${LIB_DIR}" "${BIN_DIR}"
install -m 0755 "${SCRIPT_DIR}/wifi_band_picker.py" "${LIB_DIR}/wifi_band_picker.py"

# Single-quote escape LIB_DIR so metacharacters ($, `, ", \) in XDG_DATA_HOME/HOME never execute (CWE-94).
SAFE_TARGET="${LIB_DIR}/wifi_band_picker.py"
ESCAPED_TARGET="'${SAFE_TARGET//\'/\'\\\'\'}'"

{
    printf '%s\n' '#!/usr/bin/env bash'
    printf '%s\n' 'set -euo pipefail'
    printf 'exec python3 -Es %s "$@"\n' "${ESCAPED_TARGET}"
} > "${BIN_DIR}/wifi-band-picker"
chmod 0755 "${BIN_DIR}/wifi-band-picker"

echo "Installed wifi-band-picker to ${BIN_DIR}/wifi-band-picker"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    echo "Note: Add '${BIN_DIR}' to your PATH."
fi

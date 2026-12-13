#!/usr/bin/env python3
"""
Wi-Fi Band Picker — Universal Linux Edition
Zero-dependency Python 3 utility (stdlib only, Python 3.8+) to scan Wi-Fi networks,
inspect available frequency bands (2.4, 5, 6, 60 GHz), connect securely, and lock
or prefer a specific Wi-Fi band on Linux.

Supports:
  - Primary backend: NetworkManager (nmcli) — Ubuntu, Debian, Fedora, Arch, Mint, openSUSE, etc.
  - Fallback backend: iw + wpa_cli (wpa_supplicant) — minimal/headless Linux distributions.
  - Strict RBAC: Standard users can scan, connect, and use session BssidOnly mode;
    permanent PreferBand, BandOnly, --restore, and --reset-defaults require root (sudo).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

MAX_STATE_FILE_BYTES = 1_048_576
MAX_PRESET_ENTRIES = 2048
MAX_CMD_OUTPUT_BYTES = 4_194_304
MAX_SCAN_APS = 4096
MAX_PROFILES = 1024

ANSI_OSC_RE = re.compile(r"\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)")
ANSI_DCS_RE = re.compile(r"\x1B[PX^_][^\x1B]*\x1B\\")
ANSI_ESCAPE_RE = re.compile(r"(?:\x1B\[|\x9B)[0-9;?]*[ -/]*[@-~]")
ANSI_TWO_BYTE_RE = re.compile(r"\x1B[@-~]")
BIDI_RE = re.compile(r"[\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]")
CTRL_CHARS_RE = re.compile(r"[\x00-\x1F\x7F-\x9F]")
BSSID_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
VALID_MODES = ("BssidOnly", "PreferBand", "BandOnly")
VALID_BANDS = ("2.4 GHz", "5 GHz", "6 GHz", "60 GHz")
VALID_ROAMING_LEVELS = ("lowest", "low", "medium", "high", "highest", "default")

# ANSI colors (auto-disabled when stdout is not a TTY)
USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def ctext(text: str, code: str) -> str:
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def info(msg: str) -> None:
    print(ctext(msg, "36"))


def ok(msg: str) -> None:
    print(ctext(msg, "32"))


def warn(msg: str) -> None:
    print(ctext(f"WARNING: {msg}", "33"), file=sys.stderr)


def err(msg: str) -> None:
    print(ctext(msg, "31"), file=sys.stderr)


class PickerError(Exception):
    """Expected operational error."""


class AccessDeniedError(PickerError):
    """Raised when a standard user attempts a root-only action."""


class CancelledError(PickerError):
    """Raised when the user cancels an interactive prompt."""


def format_safe_text(text: str) -> str:
    if not text:
        return ""
    clean = ANSI_OSC_RE.sub("", text)
    clean = ANSI_DCS_RE.sub("", clean)
    clean = ANSI_ESCAPE_RE.sub("", clean)
    clean = ANSI_TWO_BYTE_RE.sub("", clean)
    clean = BIDI_RE.sub("", clean)
    return CTRL_CHARS_RE.sub("?", clean)


def get_band(freq_mhz: int) -> str:
    if 2400 <= freq_mhz < 2500:
        return "2.4 GHz"
    if 4900 <= freq_mhz < 5925:
        return "5 GHz"
    if 5925 <= freq_mhz <= 7125:
        return "6 GHz"
    if 57000 <= freq_mhz <= 71000:
        return "60 GHz"
    return f"{freq_mhz / 1000.0:.3f} GHz (frequency)"


def get_wifi_channel(freq_mhz: int) -> Optional[int]:
    if freq_mhz <= 0:
        return None
    if freq_mhz >= 100000:
        freq_mhz = round(freq_mhz / 1000.0)
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472 and (freq_mhz - 2407) % 5 == 0:
        return (freq_mhz - 2407) // 5
    if 5000 <= freq_mhz < 5925 and (freq_mhz - 5000) % 5 == 0:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115 and (freq_mhz - 5950) % 5 == 0:
        return (freq_mhz - 5950) // 5
    if freq_mhz == 5935:
        return 2
    if 58320 <= freq_mhz <= 69120 and (freq_mhz - 56160) % 2160 == 0:
        return (freq_mhz - 56160) // 2160
    return None


def band_priority(band_name: str) -> int:
    return {"60 GHz": 4, "6 GHz": 3, "5 GHz": 2, "2.4 GHz": 1}.get(band_name, 0)


def select_best_band_ap(aps: Sequence["AccessPoint"], min_signal: int = 55) -> Optional["AccessPoint"]:
    ap_list = list(aps)
    if not ap_list:
        return None
    eligible = [ap for ap in ap_list if ap.signal >= min_signal]
    if eligible:
        return max(eligible, key=lambda ap: (band_priority(ap.band), ap.signal))
    return max(ap_list, key=lambda ap: (ap.signal, band_priority(ap.band)))


def resolve_band_name(raw_band: str) -> str:
    if not raw_band:
        return ""
    b = raw_band.strip()
    if re.match(r"(?i)^2[.,]?4(\s*ghz)?$", b):
        return "2.4 GHz"
    if re.match(r"(?i)^5(\s*ghz)?$", b):
        return "5 GHz"
    if re.match(r"(?i)^6(\s*ghz)?$", b):
        return "6 GHz"
    if re.match(r"(?i)^60(\s*ghz)?$", b):
        return "60 GHz"
    return b


def band_to_nm_band(band_name: str) -> Optional[str]:
    if band_name == "2.4 GHz":
        return "bg"
    if band_name == "5 GHz":
        return "a"
    # NetworkManager 802-11-wireless.band only defines 'bg' (2.4 GHz) and 'a' (5 GHz);
    # 6 GHz / 60 GHz are pinned via BSSID/frequency.
    return None


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def current_username() -> str:
    sudo_user = os.environ.get("SUDO_USER")
    if is_root() and sudo_user:
        return f"root (via {sudo_user})"
    env_user = os.environ.get("USER") or os.environ.get("LOGNAME")
    if env_user and not is_root():
        return env_user
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return env_user or "unknown"


def assert_root(action: str) -> None:
    if not is_root():
        raise AccessDeniedError(
            f"Access denied: '{action}' requires root privileges (run with sudo). "
            f"Current role: Standard User ({current_username()})."
        )


def is_wsl() -> bool:
    try:
        with open("/proc/version", "rb") as fh:
            version = fh.read(4096).decode("utf-8", errors="ignore")
        return "microsoft" in version.lower() or "wsl" in version.lower()
    except OSError:
        return False


def split_nmcli_escaped(line: str) -> List[str]:
    """Split a colon-delimited `nmcli --terse --escape yes` line, unescaping \\: and \\\\."""
    fields: List[str] = []
    buf: List[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            buf.append(line[i + 1])
            i += 2
        elif ch == ":":
            fields.append("".join(buf))
            buf = []
            i += 1
        else:
            buf.append(ch)
            i += 1
    fields.append("".join(buf))
    return fields


TRUSTED_ROOT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def find_executable(binary: str, search_path: Optional[str] = None) -> Optional[str]:
    """Minimal zero-extra-dependency executable lookup (avoids importing shutil -> zlib/bz2/lzma)."""
    if not binary:
        return None
    if "/" in binary:
        return binary if os.path.isfile(binary) and os.access(binary, os.X_OK) else None
    path_str = search_path if search_path is not None else os.environ.get("PATH", "")
    for directory in path_str.split(os.pathsep):
        if not directory:
            continue
        candidate = os.path.join(directory, binary)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def find_cmd(binary: str) -> Optional[str]:
    search_path = TRUSTED_ROOT_PATH if is_root() else os.environ.get("PATH")
    return find_executable(binary, search_path)


def run_cmd(
    args: Sequence[str],
    check: bool = True,
    input_text: Optional[str] = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    cmd_list = list(args)
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    if is_root():
        # Pin trusted system PATH when running as root to prevent untrusted PATH hijacking (CWE-426).
        env["PATH"] = TRUSTED_ROOT_PATH
        if cmd_list and "/" not in cmd_list[0]:
            resolved = find_executable(cmd_list[0], TRUSTED_ROOT_PATH)
            if not resolved:
                if check:
                    raise PickerError(f"Trusted system binary '{cmd_list[0]}' not found in {TRUSTED_ROOT_PATH}.")
                return subprocess.CompletedProcess(cmd_list, 127, stdout="", stderr=f"{cmd_list[0]}: not found")
            cmd_list[0] = resolved

    popen = subprocess.Popen(
        cmd_list,
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        if input_text is not None and popen.stdin is not None:
            try:
                popen.stdin.write(input_text.encode("utf-8"))
            except BrokenPipeError:
                pass
            finally:
                popen.stdin.close()
                popen.stdin = None

        out_bytes = popen.stdout.read(MAX_CMD_OUTPUT_BYTES + 1) if popen.stdout is not None else b""
        if len(out_bytes) > MAX_CMD_OUTPUT_BYTES:
            popen.kill()
            popen.wait()
            raise PickerError(f"Command output from '{cmd_list[0]}' exceeded {MAX_CMD_OUTPUT_BYTES}-byte memory cap.")
        err_bytes = popen.stderr.read(65536) if popen.stderr is not None else b""
        returncode = popen.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        popen.kill()
        popen.wait()
        raise PickerError(f"Command timed out after {timeout}s: {cmd_list[0]}")
    finally:
        if popen.stdout is not None:
            popen.stdout.close()
        if popen.stderr is not None:
            popen.stderr.close()

    stdout_str = out_bytes.decode("utf-8", errors="replace")
    stderr_str = err_bytes.decode("utf-8", errors="replace")
    proc = subprocess.CompletedProcess(cmd_list, returncode, stdout=stdout_str, stderr=stderr_str)
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise PickerError(f"Command failed ({' '.join(args)}): {detail or f'exit {proc.returncode}'}")
    return proc


@dataclasses.dataclass
class WifiInterface:
    name: str
    description: str
    state: str = "unknown"


@dataclasses.dataclass
class AccessPoint:
    ssid: str
    ssid_hex: str
    bssid: str
    freq_mhz: int
    signal: int
    security: str
    in_use: bool = False

    @property
    def band(self) -> str:
        return get_band(self.freq_mhz)

    @property
    def is_secured(self) -> bool:
        sec = (self.security or "").strip().lower()
        return bool(sec and sec not in ("--", "none", "open"))

    @property
    def is_enterprise(self) -> bool:
        return "802.1x" in (self.security or "").lower()

    @property
    def is_owe(self) -> bool:
        return "owe" in (self.security or "").lower()


@dataclasses.dataclass
class SavedProfile:
    name: str
    uuid: str
    ssid: str
    ssid_hex: str
    band: str = ""
    bssid: str = ""


@dataclasses.dataclass
class ConnectionStatus:
    connected: bool
    ssid: str = ""
    bssid: str = ""
    freq_mhz: int = 0
    signal: int = 0
    rx_mbps: Optional[float] = None
    tx_mbps: Optional[float] = None


def ssid_to_hex(ssid: str) -> str:
    return ssid.encode("utf-8", errors="surrogateescape").hex().upper()


def select_item(items: Sequence, prompt: str, label_fn):
    items = list(items)
    if not items:
        raise PickerError("No options available.")
    if len(items) == 1:
        print(label_fn(items[0]))
        return items[0]
    for idx, item in enumerate(items, start=1):
        print(f"{idx:3d}. {label_fn(item)}")
    while True:
        try:
            raw = input(f"{prompt} (1-{len(items)}, Q to quit): ")
        except (EOFError, KeyboardInterrupt):
            raise CancelledError("Cancelled.")
        answer = raw.strip()
        if answer.lower() == "q":
            raise CancelledError("Cancelled.")
        if answer.isdigit():
            num = int(answer)
            if 1 <= num <= len(items):
                return items[num - 1]


def get_backup_path(iface_name: str) -> Path:
    safe_iface = re.sub(r"[^A-Za-z0-9_.-]", "_", iface_name)
    safe_iface = safe_iface.replace("..", "_").strip("._") or "wlan"
    if is_root():
        base = Path("/var/lib/wifi-band-picker")
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        base = Path(xdg) / "wifi-band-picker" if xdg else Path.home() / ".local" / "share" / "wifi-band-picker"
    return base / f"{safe_iface}.json"


def get_presets_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) / "wifi-band-picker" if xdg else Path.home() / ".config" / "wifi-band-picker"
    return base / "presets.json"


def read_bounded_file(path: Path, max_bytes: int = MAX_STATE_FILE_BYTES) -> str:
    """Read a regular file safely with O_NOFOLLOW + O_NONBLOCK and a strict byte ceiling (prevents OOM & FIFO hangs)."""
    if path.is_symlink():
        raise PickerError(f"Security check failed: file '{path}' is a symbolic link.")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PickerError(f"Security check failed: '{path}' is not a regular file.")
        if st.st_size > max_bytes:
            raise PickerError(f"File '{path}' ({st.st_size} bytes) exceeds {max_bytes}-byte memory limit.")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PickerError(f"File '{path}' exceeds {max_bytes}-byte memory limit.")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def atomic_secure_write(path: Path, content: str) -> None:
    """Write file atomically with 0600 permissions, rejecting symlinks and oversized payloads."""
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_STATE_FILE_BYTES:
        raise PickerError(f"Refusing to write state file exceeding {MAX_STATE_FILE_BYTES} bytes.")
    parent = path.parent
    if parent.is_symlink():
        raise PickerError(f"Security check failed: parent directory '{parent}' is a symbolic link.")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise PickerError(f"Security check failed: target file '{path}' is a symbolic link.")
    tmp_path = parent / f".{path.name}.tmp.{os.getpid()}"
    if tmp_path.exists() or tmp_path.is_symlink():
        tmp_path.unlink()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        if path.is_symlink():
            tmp_path.unlink(missing_ok=True)
            raise PickerError(f"Security check failed: target file '{path}' became a symbolic link.")
        os.replace(str(tmp_path), str(path))
        os.chmod(str(path), 0o600)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def read_presets(path: Optional[Path] = None) -> Dict[str, dict]:
    target = path or get_presets_path()
    result: Dict[str, dict] = {}
    if target.is_symlink():
        raise PickerError(f"Security check failed: presets file '{target}' is a symbolic link.")
    if not target.exists():
        return result
    try:
        raw = json.loads(read_bounded_file(target, MAX_STATE_FILE_BYTES))
        if isinstance(raw, dict) and isinstance(raw.get("presets"), dict):
            for ssid, entry in raw["presets"].items():
                if len(result) >= MAX_PRESET_ENTRIES:
                    warn(f"Presets file exceeds {MAX_PRESET_ENTRIES} entries; truncating excess entries.")
                    break
                if not isinstance(ssid, str) or not ssid or len(ssid) > 64 or not isinstance(entry, dict):
                    continue
                band_val = entry.get("band")
                if not isinstance(band_val, str) or not band_val.strip():
                    continue
                norm_band = resolve_band_name(format_safe_text(band_val))
                if norm_band not in VALID_BANDS:
                    continue
                mode_val = entry.get("mode", "BssidOnly")
                if mode_val not in VALID_MODES:
                    mode_val = "BssidOnly"
                result[ssid] = {
                    "ssid": ssid,
                    "band": norm_band,
                    "mode": mode_val,
                    "updated": format_safe_text(str(entry.get("updated", ""))),
                }
    except Exception:
        warn(f"Presets file '{target}' is unreadable, oversized, or corrupted; ignoring it.")
    return result


def write_presets(presets: Dict[str, dict], path: Optional[Path] = None) -> None:
    target = path or get_presets_path()
    if len(presets) > MAX_PRESET_ENTRIES:
        raise PickerError(f"Preset count ({len(presets)}) exceeds maximum limit of {MAX_PRESET_ENTRIES}.")
    ordered = {}
    for ssid in sorted(presets.keys()):
        if len(ssid) > 64:
            raise PickerError("SSID length exceeds 64-character safety limit.")
        e = presets[ssid]
        ordered[ssid] = {
            "band": str(e["band"]),
            "mode": str(e.get("mode", "BssidOnly")),
            "updated": str(e.get("updated") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        }
    atomic_secure_write(target, json.dumps({"version": 1, "presets": ordered}, indent=2))


class BaseBackend:
    name = "base"

    def ensure_prerequisites(self) -> None:
        pass

    def list_interfaces(self) -> List[WifiInterface]:
        raise NotImplementedError

    def scan(self, iface: WifiInterface) -> List[AccessPoint]:
        raise NotImplementedError

    def list_profiles(self, iface: WifiInterface) -> List[SavedProfile]:
        raise NotImplementedError

    def create_profile(self, iface: WifiInterface, ap: AccessPoint, password: Optional[str]) -> SavedProfile:
        raise NotImplementedError

    def apply_band_policy(
        self,
        iface: WifiInterface,
        profile: SavedProfile,
        band_name: str,
        bssid: str,
        mode: str,
        backup_path: Path,
    ) -> None:
        raise NotImplementedError

    def restore_backup(self, iface: WifiInterface, backup_path: Path) -> int:
        raise NotImplementedError

    def reset_defaults(self, iface: WifiInterface) -> int:
        raise NotImplementedError

    def connect(
        self,
        iface: WifiInterface,
        profile: SavedProfile,
        bssid: str,
        pin_bssid: bool,
    ) -> bool:
        raise NotImplementedError

    def status(self, iface: WifiInterface, cached_aps: Sequence[AccessPoint]) -> ConnectionStatus:
        raise NotImplementedError

    def set_roaming(self, iface: WifiInterface, level: str, backup_path: Path) -> str:
        raise NotImplementedError

    def doctor_checks(self) -> List[dict]:
        return []


def _parse_iw_link(iface_name: str) -> Tuple[Optional[str], Optional[int], Optional[float], Optional[float]]:
    if not find_cmd("iw"):
        return None, None, None, None
    proc = run_cmd(["iw", "dev", iface_name, "link"], check=False, timeout=10)
    if proc.returncode != 0 or "Not connected" in proc.stdout:
        return None, None, None, None
    bssid = None
    freq = None
    rx = None
    tx = None
    for line in proc.stdout.splitlines():
        line = line.strip()
        m = re.match(r"Connected to ([0-9a-fA-F:]{17})", line)
        if m:
            bssid = m.group(1).upper()
        m = re.match(r"freq:\s*(\d+)", line)
        if m:
            freq = int(m.group(1))
        m = re.match(r"rx bitrate:\s*([0-9.]+)\s*MBit/s", line)
        if m:
            rx = float(m.group(1))
        m = re.match(r"tx bitrate:\s*([0-9.]+)\s*MBit/s", line)
        if m:
            tx = float(m.group(1))
    return bssid, freq, rx, tx


class NetworkManagerBackend(BaseBackend):
    name = "NetworkManager (nmcli)"

    def ensure_prerequisites(self) -> None:
        # 1. Unblock rfkill Wi-Fi soft-block if present.
        if find_cmd("rfkill"):
            proc = run_cmd(["rfkill", "list", "wifi"], check=False)
            if "Soft blocked: yes" in proc.stdout:
                if is_root():
                    warn("Wi-Fi is soft-blocked by rfkill; unblocking...")
                    run_cmd(["rfkill", "unblock", "wifi"], check=False)
                else:
                    warn("Wi-Fi is soft-blocked by rfkill. Run 'sudo rfkill unblock wifi' or toggle Wi-Fi on.")
            if "Hard blocked: yes" in proc.stdout:
                raise PickerError("Wi-Fi is hardware-blocked (check physical Wi-Fi switch or BIOS/Airplane mode).")

        # 2. Ensure NetworkManager service is active.
        if find_cmd("systemctl"):
            proc = run_cmd(["systemctl", "is-active", "NetworkManager"], check=False)
            if proc.stdout.strip() != "active":
                if is_root():
                    warn("Starting NetworkManager service...")
                    run_cmd(["systemctl", "start", "NetworkManager"], check=True)
                    time.sleep(2)
                else:
                    raise PickerError(
                        "NetworkManager service is not running. Start it with 'sudo systemctl start NetworkManager'."
                    )

        # 3. Ensure Wi-Fi radio is enabled.
        radio = run_cmd(["nmcli", "radio", "wifi"], check=False)
        if radio.returncode == 0 and radio.stdout.strip().lower() == "disabled":
            if is_root():
                warn("Wi-Fi radio is disabled in NetworkManager; enabling...")
                run_cmd(["nmcli", "radio", "wifi", "on"], check=False)
                time.sleep(2)
            else:
                raise PickerError("Wi-Fi radio is disabled. Enable Wi-Fi via 'nmcli radio wifi on' or desktop settings.")

    def list_interfaces(self) -> List[WifiInterface]:
        proc = run_cmd(["nmcli", "--terse", "--escape", "yes", "--fields", "DEVICE,TYPE,STATE", "dev", "status"])
        ifaces: List[WifiInterface] = []
        for line in proc.stdout.splitlines():
            if not line.strip():
                continue
            parts = split_nmcli_escaped(line)
            if len(parts) < 3:
                continue
            dev, dev_type, state = parts[0], parts[1], parts[2]
            if dev_type != "wifi":
                continue
            desc = dev
            if find_cmd("ethtool"):
                et = run_cmd(["ethtool", "-i", dev], check=False)
                for el in et.stdout.splitlines():
                    if el.startswith("driver:"):
                        desc = f"{dev} ({el.split(':', 1)[1].strip()})"
                        break
            ifaces.append(WifiInterface(name=dev, description=desc, state=state))
        return ifaces

    def scan(self, iface: WifiInterface) -> List[AccessPoint]:
        # Bring interface up if root and unmanaged/down.
        if is_root() and find_cmd("ip"):
            run_cmd(["ip", "link", "set", iface.name, "up"], check=False)

        proc = run_cmd(
            [
                "nmcli",
                "--terse",
                "--escape",
                "yes",
                "--fields",
                "SSID,BSSID,FREQ,SIGNAL,SECURITY,IN-USE",
                "dev",
                "wifi",
                "list",
                "--rescan",
                "yes",
                "ifname",
                iface.name,
            ],
            timeout=30,
        )
        aps: List[AccessPoint] = []
        for line in proc.stdout.splitlines():
            if len(aps) >= MAX_SCAN_APS:
                break
            if not line.strip():
                continue
            parts = split_nmcli_escaped(line)
            if len(parts) < 6:
                continue
            ssid, bssid, freq_str, sig_str, security, in_use = parts[:6]
            if not ssid or len(ssid) > 64:
                continue
            bssid = bssid.upper()
            if not BSSID_RE.match(bssid):
                continue
            m_freq = re.search(r"(\d+)", freq_str)
            if not m_freq:
                continue
            freq_mhz = int(m_freq.group(1))
            if not (1000 <= freq_mhz <= 100000):
                continue
            signal = min(100, max(0, int(sig_str))) if sig_str.isdigit() else 0
            aps.append(
                AccessPoint(
                    ssid=ssid,
                    ssid_hex=ssid_to_hex(ssid),
                    bssid=bssid,
                    freq_mhz=freq_mhz,
                    signal=signal,
                    security=security.strip() or "Open",
                    in_use=(in_use.strip() == "*"),
                )
            )
        return aps

    def list_profiles(self, iface: WifiInterface) -> List[SavedProfile]:
        proc = run_cmd(["nmcli", "--terse", "--escape", "yes", "--fields", "NAME,UUID,TYPE", "con", "show"])
        profiles: List[SavedProfile] = []
        for line in proc.stdout.splitlines():
            if len(profiles) >= MAX_PROFILES:
                break
            if not line.strip():
                continue
            parts = split_nmcli_escaped(line)
            if len(parts) < 3:
                continue
            name, uuid, ctype = parts[:3]
            if ctype != "802-11-wireless":
                continue
            detail = run_cmd(
                [
                    "nmcli",
                    "--terse",
                    "--escape",
                    "yes",
                    "--get-values",
                    "802-11-wireless.ssid,802-11-wireless.band,802-11-wireless.bssid",
                    "con",
                    "show",
                    uuid,
                ],
                check=False,
            )
            vals = detail.stdout.splitlines()
            ssid = vals[0] if len(vals) > 0 and vals[0] else name
            band = vals[1] if len(vals) > 1 else ""
            bssid = vals[2].upper() if len(vals) > 2 else ""
            profiles.append(
                SavedProfile(
                    name=name,
                    uuid=uuid,
                    ssid=ssid,
                    ssid_hex=ssid_to_hex(ssid),
                    band=band,
                    bssid=bssid,
                )
            )
        return profiles

    def create_profile(self, iface: WifiInterface, ap: AccessPoint, password: Optional[str]) -> SavedProfile:
        con_name = ap.ssid
        add_cmd = [
            "nmcli",
            "con",
            "add",
            "type",
            "wifi",
            "ifname",
            iface.name,
            "con-name",
            con_name,
            "ssid",
            ap.ssid,
        ]
        if ap.is_owe:
            add_cmd += ["wifi-sec.key-mgmt", "owe"]
        elif ap.is_secured and password:
            key_mgmt = "sae" if "wpa3" in ap.security.lower() and "wpa2" not in ap.security.lower() else "wpa-psk"
            add_cmd += ["wifi-sec.key-mgmt", key_mgmt]
        else:
            add_cmd += ["connection.autoconnect", "no"]

        run_cmd(add_cmd, check=True)

        if ap.is_secured and not ap.is_owe and password:
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
                raise PickerError("Wi-Fi passphrase contains invalid control characters.")
            # Pass passphrase strictly via nmcli interactive mode on stdin (never in process argv — CWE-214).
            script = f"set 802-11-wireless-security.psk {password}\nsave persistent\nquit\n"
            proc = run_cmd(["nmcli", "con", "edit", "id", con_name], check=False, input_text=script)
            if proc.returncode != 0:
                run_cmd(["nmcli", "con", "delete", "id", con_name], check=False)
                raise PickerError("Failed to store Wi-Fi passphrase in NetworkManager securely.")

        for p in self.list_profiles(iface):
            if p.name == con_name or p.ssid_hex == ap.ssid_hex:
                return p
        return SavedProfile(name=con_name, uuid="", ssid=ap.ssid, ssid_hex=ap.ssid_hex)

    @staticmethod
    def _con_selector(profile: SavedProfile) -> List[str]:
        return ["uuid", profile.uuid] if profile.uuid else ["id", profile.name]

    def apply_band_policy(
        self,
        iface: WifiInterface,
        profile: SavedProfile,
        band_name: str,
        bssid: str,
        mode: str,
        backup_path: Path,
    ) -> None:
        assert_root(f"--mode {mode}")
        if backup_path.is_symlink():
            raise PickerError(f"Security check failed: backup file '{backup_path}' is a symbolic link.")
        target_id = profile.uuid or profile.name
        selector = self._con_selector(profile)
        snapshot = {
            "profile_name": profile.name,
            "profile_uuid": profile.uuid,
            "band": profile.band,
            "bssid": profile.bssid,
        }
        existing: Dict[str, dict] = {}
        if backup_path.exists():
            try:
                data = json.loads(read_bounded_file(backup_path, MAX_STATE_FILE_BYTES))
                existing = data.get("profiles", {})
            except Exception:
                existing = {}
        if target_id not in existing:
            existing[target_id] = snapshot
            atomic_secure_write(
                backup_path,
                json.dumps({"backend": self.name, "interface": iface.name, "profiles": existing}, indent=2),
            )

        nm_band = band_to_nm_band(band_name)
        mod_args: List[str] = ["nmcli", "con", "modify"] + selector
        if mode == "PreferBand":
            if nm_band:
                mod_args += ["802-11-wireless.band", nm_band, "802-11-wireless.bssid", ""]
            else:
                # 6 GHz / 60 GHz: NetworkManager has no 'band' token for 6 GHz yet; pin BSSID.
                mod_args += ["802-11-wireless.band", "", "802-11-wireless.bssid", bssid]
        elif mode == "BandOnly":
            mod_args += ["802-11-wireless.band", nm_band or "", "802-11-wireless.bssid", bssid]

        try:
            run_cmd(mod_args, check=True)
        except Exception:
            # Rollback on failure
            try:
                run_cmd(
                    ["nmcli", "con", "modify"] + selector + [
                        "802-11-wireless.band",
                        profile.band,
                        "802-11-wireless.bssid",
                        profile.bssid,
                    ],
                    check=False,
                )
            except Exception:
                pass
            raise

    def restore_backup(self, iface: WifiInterface, backup_path: Path) -> int:
        assert_root("--restore")
        if backup_path.is_symlink():
            raise PickerError(f"Security check failed: backup file '{backup_path}' is a symbolic link.")
        if not backup_path.exists():
            raise PickerError(f"No saved backup found at {backup_path}. Use --reset-defaults to clear band overrides.")
        data = json.loads(read_bounded_file(backup_path, MAX_STATE_FILE_BYTES))
        profiles = data.get("profiles", {})
        if not isinstance(profiles, dict):
            raise PickerError(f"Backup file '{backup_path}' has an invalid format.")
        restored = 0
        for target_id, snap in profiles.items():
            if not isinstance(target_id, str) or not target_id or target_id.startswith("-") or not isinstance(snap, dict):
                warn(f"Skipping invalid backup entry '{format_safe_text(str(target_id))}'.")
                continue
            band_val = str(snap.get("band", ""))
            bssid_val = str(snap.get("bssid", "")).upper()
            if band_val not in ("", "a", "bg"):
                warn(f"Skipping invalid backup band '{format_safe_text(band_val)}' for '{format_safe_text(target_id)}'.")
                continue
            if bssid_val and not BSSID_RE.match(bssid_val):
                warn(f"Skipping invalid backup BSSID '{format_safe_text(bssid_val)}' for '{format_safe_text(target_id)}'.")
                continue
            sel_kind = "uuid" if snap.get("profile_uuid") == target_id and target_id else "id"
            proc = run_cmd(
                [
                    "nmcli",
                    "con",
                    "modify",
                    sel_kind,
                    target_id,
                    "802-11-wireless.band",
                    band_val,
                    "802-11-wireless.bssid",
                    bssid_val,
                ],
                check=False,
            )
            if proc.returncode == 0:
                restored += 1
        return restored

    def reset_defaults(self, iface: WifiInterface) -> int:
        assert_root("--reset-defaults")
        profiles = self.list_profiles(iface)
        reset_count = 0
        for p in profiles:
            if not p.band and not p.bssid:
                continue
            run_cmd(
                ["nmcli", "con", "modify"] + self._con_selector(p) + [
                    "802-11-wireless.band",
                    "",
                    "802-11-wireless.bssid",
                    "",
                ],
                check=True,
            )
            print(f"  Reset profile '{format_safe_text(p.name)}': band='{p.band}' bssid='{p.bssid}' -> defaults")
            reset_count += 1
        return reset_count

    def connect(
        self,
        iface: WifiInterface,
        profile: SavedProfile,
        bssid: str,
        pin_bssid: bool,
    ) -> bool:
        if pin_bssid:
            proc = run_cmd(
                ["nmcli", "dev", "wifi", "connect", bssid, "ifname", iface.name],
                check=False,
                timeout=25,
            )
            if proc.returncode == 0:
                return True
            warn("Direct BSSID connect was not honored by NetworkManager/driver; falling back to profile activation...")

        proc = run_cmd(["nmcli", "con", "up"] + self._con_selector(profile) + ["ifname", iface.name], check=False, timeout=25)
        return proc.returncode == 0

    def status(self, iface: WifiInterface, cached_aps: Sequence[AccessPoint]) -> ConnectionStatus:
        bssid, freq_mhz, rx, tx = _parse_iw_link(iface.name)
        proc = run_cmd(
            [
                "nmcli",
                "--terse",
                "--escape",
                "yes",
                "--fields",
                "IN-USE,SSID,BSSID,FREQ,SIGNAL",
                "dev",
                "wifi",
                "list",
                "--rescan",
                "no",
                "ifname",
                iface.name,
            ],
            check=False,
        )
        for line in proc.stdout.splitlines():
            parts = split_nmcli_escaped(line)
            if len(parts) >= 5 and parts[0].strip() == "*":
                ssid = parts[1]
                nm_bssid = parts[2].upper()
                m_freq = re.search(r"(\d+)", parts[3])
                nm_freq = int(m_freq.group(1)) if m_freq else 0
                sig = int(parts[4]) if parts[4].isdigit() else 0
                return ConnectionStatus(
                    connected=True,
                    ssid=ssid,
                    bssid=bssid or nm_bssid,
                    freq_mhz=freq_mhz or nm_freq,
                    signal=sig,
                    rx_mbps=rx,
                    tx_mbps=tx,
                )
        if bssid:
            matched = next((ap for ap in cached_aps if ap.bssid == bssid), None)
            return ConnectionStatus(
                connected=True,
                ssid=matched.ssid if matched else "",
                bssid=bssid,
                freq_mhz=freq_mhz or (matched.freq_mhz if matched else 0),
                signal=matched.signal if matched else 0,
                rx_mbps=rx,
                tx_mbps=tx,
            )
        return ConnectionStatus(connected=False)

    def set_roaming(self, iface: WifiInterface, level: str, backup_path: Path) -> str:
        assert_root(f"--roaming {level}")
        # Map roaming aggressiveness to NetworkManager / wpa_supplicant bgscan thresholds.
        bgscan_map = {
            "lowest": "simple:300:-85:600",
            "low": "simple:120:-78:300",
            "medium": "simple:30:-65:300",
            "high": "simple:15:-58:120",
            "highest": "simple:5:-50:30",
            "default": "",
        }
        if level not in bgscan_map:
            raise PickerError(f"Unsupported roaming level '{level}'.")
        st = self.status(iface, [])
        profiles = self.list_profiles(iface)
        target = next((p for p in profiles if st.connected and p.ssid == st.ssid), None) or (profiles[0] if profiles else None)
        if not target:
            raise PickerError("No saved NetworkManager Wi-Fi profile found to configure roaming.")
        proc = run_cmd(
            ["nmcli", "con", "modify"] + self._con_selector(target) + ["802-11-wireless.bgscan", bgscan_map[level]],
            check=False,
        )
        if proc.returncode != 0:
            raise PickerError(
                f"This NetworkManager version does not support '802-11-wireless.bgscan' directly ({proc.stderr.strip() or 'unsupported'})."
            )
        return f"Set roaming '{level}' on profile '{format_safe_text(target.name)}' (bgscan='{bgscan_map[level] or 'default'}')"

    def doctor_checks(self) -> List[dict]:
        checks: List[dict] = []
        if find_cmd("rfkill"):
            proc = run_cmd(["rfkill", "list", "wifi"], check=False)
            hard = "Hard blocked: yes" in proc.stdout
            soft = "Soft blocked: yes" in proc.stdout
            checks.append({
                "name": "rfkill",
                "status": "fail" if hard else ("warn" if soft else "ok"),
                "detail": "Hard blocked" if hard else ("Soft blocked" if soft else "Wi-Fi unblocked"),
            })
        if find_cmd("systemctl"):
            proc = run_cmd(["systemctl", "is-active", "NetworkManager"], check=False)
            active = proc.stdout.strip() == "active"
            checks.append({
                "name": "NetworkManager",
                "status": "ok" if active else "fail",
                "detail": f"Service={proc.stdout.strip() or 'inactive'}",
            })
        radio = run_cmd(["nmcli", "radio", "wifi"], check=False)
        radio_val = radio.stdout.strip().lower()
        checks.append({
            "name": "WifiRadio",
            "status": "ok" if radio_val == "enabled" else "fail",
            "detail": f"Radio={radio_val or 'unknown'}",
        })
        ifaces = self.list_interfaces()
        checks.append({
            "name": "WifiInterfaces",
            "status": "ok" if ifaces else "fail",
            "detail": "; ".join(i.description for i in ifaces) if ifaces else "No active Wi-Fi interfaces",
        })
        return checks


class DemoBackend(BaseBackend):
    """Simulated Linux Wi-Fi backend for verifying workflows in WSL / CI without hardware."""

    name = "Demo/WSL Simulator"

    def __init__(self) -> None:
        self._aps = [
            AccessPoint("Office-WiFi", ssid_to_hex("Office-WiFi"), "AA:BB:CC:11:22:50", 5180, 91, "WPA2 WPA3"),
            AccessPoint("Office-WiFi", ssid_to_hex("Office-WiFi"), "AA:BB:CC:11:22:24", 2437, 84, "WPA2 WPA3"),
            AccessPoint("Office-WiFi", ssid_to_hex("Office-WiFi"), "AA:BB:CC:11:22:60", 6115, 76, "WPA3"),
            AccessPoint("Cafe-Guest", ssid_to_hex("Cafe-Guest"), "DD:EE:FF:00:11:22", 2412, 68, "Open"),
            AccessPoint("Home-Fiber", ssid_to_hex("Home-Fiber"), "10:20:30:40:50:55", 5745, 79, "WPA2"),
        ]
        self._profiles = [
            SavedProfile("Office-WiFi", "demo-uuid-1", "Office-WiFi", ssid_to_hex("Office-WiFi")),
        ]
        self._connected: Optional[AccessPoint] = self._aps[0]
        self._roaming_level: str = "medium"

    def list_interfaces(self) -> List[WifiInterface]:
        return [WifiInterface(name="wlan0", description="wlan0 (demo-iwlwifi simulated)", state="connected")]

    def scan(self, iface: WifiInterface) -> List[AccessPoint]:
        return list(self._aps)

    def list_profiles(self, iface: WifiInterface) -> List[SavedProfile]:
        return list(self._profiles)

    def create_profile(self, iface: WifiInterface, ap: AccessPoint, password: Optional[str]) -> SavedProfile:
        prof = SavedProfile(ap.ssid, f"demo-uuid-{len(self._profiles) + 1}", ap.ssid, ap.ssid_hex)
        self._profiles.append(prof)
        return prof

    def apply_band_policy(
        self,
        iface: WifiInterface,
        profile: SavedProfile,
        band_name: str,
        bssid: str,
        mode: str,
        backup_path: Path,
    ) -> None:
        assert_root(f"--mode {mode}")
        atomic_secure_write(
            backup_path,
            json.dumps(
                {
                    "backend": self.name,
                    "interface": iface.name,
                    "profiles": {
                        profile.uuid: {
                            "profile_name": profile.name,
                            "profile_uuid": profile.uuid,
                            "band": profile.band,
                            "bssid": profile.bssid,
                        }
                    },
                },
                indent=2,
            ),
        )
        profile.band = band_to_nm_band(band_name) or ""
        profile.bssid = bssid if mode == "BandOnly" else ""

    def restore_backup(self, iface: WifiInterface, backup_path: Path) -> int:
        assert_root("--restore")
        if not backup_path.exists():
            raise PickerError(f"No saved backup found at {backup_path}.")
        data = json.loads(read_bounded_file(backup_path, MAX_STATE_FILE_BYTES))
        return len(data.get("profiles", {}))

    def reset_defaults(self, iface: WifiInterface) -> int:
        assert_root("--reset-defaults")
        count = 0
        for p in self._profiles:
            if p.band or p.bssid:
                p.band = ""
                p.bssid = ""
                count += 1
        return count

    def connect(self, iface: WifiInterface, profile: SavedProfile, bssid: str, pin_bssid: bool) -> bool:
        self._connected = next((ap for ap in self._aps if ap.bssid == bssid), self._aps[0])
        return True

    def status(self, iface: WifiInterface, cached_aps: Sequence[AccessPoint]) -> ConnectionStatus:
        if not self._connected:
            return ConnectionStatus(connected=False)
        return ConnectionStatus(
            connected=True,
            ssid=self._connected.ssid,
            bssid=self._connected.bssid,
            freq_mhz=self._connected.freq_mhz,
            signal=self._connected.signal,
            rx_mbps=866.7 if self._connected.band != "2.4 GHz" else 144.4,
            tx_mbps=866.7 if self._connected.band != "2.4 GHz" else 144.4,
        )

    def set_roaming(self, iface: WifiInterface, level: str, backup_path: Path) -> str:
        assert_root(f"--roaming {level}")
        if level not in VALID_ROAMING_LEVELS:
            raise PickerError(f"Unsupported roaming level '{level}'.")
        prev = self._roaming_level
        self._roaming_level = "medium" if level == "default" else level
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        existing = {}
        if backup_path.exists():
            try:
                existing = json.loads(read_bounded_file(backup_path, MAX_STATE_FILE_BYTES))
            except Exception:
                existing = {}
        existing.setdefault("backend", self.name)
        existing.setdefault("interface", iface.name)
        existing.setdefault("profiles", {})
        existing.setdefault("roaming", prev)
        atomic_secure_write(backup_path, json.dumps(existing, indent=2))
        return f"Demo roaming updated: '{prev}' -> '{self._roaming_level}'"

    def doctor_checks(self) -> List[dict]:
        return [
            {"name": "Backend", "status": "ok", "detail": self.name},
            {"name": "WifiInterfaces", "status": "ok", "detail": "wlan0 (demo-iwlwifi simulated)"},
            {"name": "RoamingAggressiveness", "status": "ok", "detail": f"level={self._roaming_level}"},
        ]


def detect_backend(demo: bool = False) -> BaseBackend:
    if demo:
        return DemoBackend()
    if find_cmd("nmcli"):
        return NetworkManagerBackend()
    if is_wsl():
        raise PickerError(
            "WSL2 detected without NetworkManager or a Linux Wi-Fi adapter.\n"
            "WSL2 uses a virtual Ethernet bridge and does not expose Windows Wi-Fi hardware directly "
            "(unless a USB Wi-Fi dongle is attached via usbipd-win).\n"
            "Tip: Run with '--demo' to test all Linux workflows in WSL, or run on a native Linux machine with NetworkManager (nmcli)."
        )
    raise PickerError(
        "No supported Linux Wi-Fi manager found. Install NetworkManager ('nmcli') — e.g., "
        "'sudo apt install network-manager' or 'sudo dnf install NetworkManager'."
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wifi-band-picker",
        description="Universal Linux Wi-Fi Band Picker (2.4 / 5 / 6 / 60 GHz) with strict root/user RBAC.",
    )
    p.add_argument("--ssid", default="", help="Target Wi-Fi SSID name (exact or substring match).")
    p.add_argument("--ssid-hex", default="", help="Target Wi-Fi SSID as hex bytes (exact match).")
    p.add_argument("--band", default="", help="Target band (e.g. '2.4 GHz', '5 GHz', '6 GHz', '5').")
    p.add_argument(
        "--mode",
        choices=list(VALID_MODES),
        default="",
        help="Band fixing mode: BssidOnly (standard user), PreferBand (root), BandOnly (root).",
    )
    p.add_argument("--interface", default="", help="Specific Wi-Fi interface name (e.g. wlan0, wlp2s0).")
    p.add_argument("--scan-only", action="store_true", help="Read-only scan of visible Wi-Fi networks and bands.")
    p.add_argument("--status", action="store_true", help="Show current Wi-Fi connection band, channel, BSSID, and rates.")
    p.add_argument("--watch", action="store_true", help="Continuously monitor signal, band, and roaming transitions.")
    p.add_argument("--interval", type=int, default=2, help="Watch polling interval in seconds (1-300, default 2).")
    p.add_argument("--count", type=int, default=0, help="Number of watch iterations (0 = run until Ctrl+C).")
    p.add_argument("--doctor", action="store_true", help="Run read-only Wi-Fi health and prerequisite diagnostics.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON output for scan/status/doctor/presets.")
    p.add_argument("--auto-best", action="store_true", help="Automatically select the best band/AP (6 -> 5 -> 2.4 GHz).")
    p.add_argument("--min-signal", type=int, default=55, help="Minimum signal %% for --auto-best band preference (0-100).")
    p.add_argument(
        "--roaming",
        choices=list(VALID_ROAMING_LEVELS),
        default="",
        help="Configure roaming aggressiveness (root only).",
    )
    p.add_argument("--save-preset", action="store_true", help="Save SSID band/mode preference to presets.json.")
    p.add_argument("--apply-presets", action="store_true", help="Match visible Wi-Fi networks against saved presets and connect.")
    p.add_argument("--list-presets", action="store_true", help="List all saved per-SSID band presets.")
    p.add_argument("--delete-preset", default="", help="Delete a saved preset by SSID name.")
    p.add_argument("--restore", action="store_true", help="Restore backed-up profile band settings (root only).")
    p.add_argument("--reset-defaults", action="store_true", help="Reset profile band/BSSID locks to defaults (root only).")
    p.add_argument("--demo", action="store_true", help="Run with simulated Linux Wi-Fi adapter (for WSL / CI testing).")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.ssid_hex and not re.match(r"^([0-9A-Fa-f]{2}){1,32}$", args.ssid_hex):
        err("Invalid --ssid-hex format (expected 2-64 hex characters).")
        return 2
    if not (0 <= args.min_signal <= 100):
        err("Invalid --min-signal (expected 0-100).")
        return 2
    if not (1 <= args.interval <= 300):
        err("Invalid --interval (expected 1-300 seconds).")
        return 2
    if not (0 <= args.count <= 10000):
        err("Invalid --count (expected 0-10000).")
        return 2

    def ui_print(msg: str, color: str = "") -> None:
        if args.json:
            return
        print(ctext(msg, color) if color else msg)

    try:
        root = is_root()
        user = current_username()
        if root:
            ui_print(f"User: {user} | Role: Root/Administrator (full access)", "36")
        else:
            ui_print(f"User: {user} | Role: Standard User (root-only commands disabled)", "33")

        # Strict RBAC gate before any backend or hardware calls.
        if args.restore:
            assert_root("--restore")
        if args.reset_defaults:
            assert_root("--reset-defaults")
        if args.roaming:
            assert_root(f"--roaming {args.roaming}")
        if args.mode in ("PreferBand", "BandOnly"):
            assert_root(f"--mode {args.mode}")

        # Fast-path preset management (no Wi-Fi hardware required).
        presets_path = get_presets_path()
        if args.list_presets:
            presets = read_presets(presets_path)
            if args.json:
                arr = [presets[k] for k in sorted(presets.keys())]
                print(json.dumps({"presets_file": str(presets_path), "count": len(arr), "presets": arr}, indent=2))
            elif not presets:
                print(f"No saved SSID band presets found ({presets_path}).")
            else:
                info(f"Saved SSID band presets ({presets_path}):")
                for k in sorted(presets.keys()):
                    p = presets[k]
                    print(f"  {format_safe_text(p['ssid'])} -> {p['band']} ({p['mode']})")
            return 0

        if args.delete_preset:
            presets = read_presets(presets_path)
            if args.delete_preset not in presets:
                raise PickerError(f"Preset for SSID '{format_safe_text(args.delete_preset)}' not found.")
            del presets[args.delete_preset]
            write_presets(presets, presets_path)
            ok(f"Deleted preset for '{format_safe_text(args.delete_preset)}'.")
            return 0

        if args.save_preset and args.ssid and args.band and not args.auto_best and not args.apply_presets:
            norm_band = resolve_band_name(args.band)
            if norm_band not in VALID_BANDS:
                err(f"Invalid --band '{format_safe_text(args.band)}' (expected 2.4 GHz, 5 GHz, 6 GHz, or 60 GHz).")
                return 2
            preset_mode = args.mode or "BssidOnly"
            presets = read_presets(presets_path)
            presets[args.ssid] = {
                "ssid": args.ssid,
                "band": norm_band,
                "mode": preset_mode,
                "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            write_presets(presets, presets_path)
            ok(f"Saved preset: '{format_safe_text(args.ssid)}' -> {norm_band} ({preset_mode})")
            return 0

        backend = detect_backend(demo=args.demo)

        if args.doctor:
            checks = backend.doctor_checks()
            presets = read_presets(presets_path)
            checks.append({
                "name": "PresetsStore",
                "status": "ok",
                "detail": f"Present ({len(presets)} preset(s))" if presets_path.exists() else "No presets saved yet",
            })
            overall = (
                "fail" if any(c["status"] == "fail" for c in checks)
                else ("warn" if any(c["status"] == "warn" for c in checks) else "ok")
            )
            if args.json:
                print(json.dumps({
                    "os": "linux",
                    "user": user,
                    "is_root": root,
                    "status": overall,
                    "checks": checks,
                }, indent=2))
            else:
                info(f"Wi-Fi Band Picker Doctor (overall: {overall.upper()})")
                for c in checks:
                    col = "32" if c["status"] == "ok" else ("33" if c["status"] == "warn" else "31")
                    print(ctext(f"  [{c['status'].upper():4s}] {c['name']}: {c['detail']}", col))
            return 0

        backend.ensure_prerequisites()

        interfaces = backend.list_interfaces()
        if not interfaces:
            if is_wsl() and not args.demo:
                raise PickerError(
                    "No Wi-Fi interfaces found in WSL2. Attach a USB Wi-Fi adapter via usbipd-win, "
                    "run on native Linux, or pass '--demo' to test the Linux workflow."
                )
            raise PickerError("No active Linux Wi-Fi adapter found. Check Wi-Fi hardware, drivers, and rfkill.")

        if args.interface:
            iface = next((i for i in interfaces if i.name == args.interface), None)
            if not iface:
                raise PickerError(f"Wi-Fi interface '{args.interface}' not found. Available: {', '.join(i.name for i in interfaces)}")
        elif args.json:
            iface = interfaces[0]
        else:
            iface = select_item(interfaces, "Select Wi-Fi adapter", lambda v: v.description)

        backup_path = get_backup_path(iface.name)

        if args.restore:
            restored = backend.restore_backup(iface, backup_path)
            if restored > 0:
                ok(f"Restored {restored} Wi-Fi profile(s) from backup. NetworkManager will reconnect normally.")
            else:
                warn("No backed-up Wi-Fi profiles matched current saved connections.")
            return 0

        if args.reset_defaults:
            count = backend.reset_defaults(iface)
            if count > 0:
                ok(f"Reset {count} Wi-Fi profile(s) to default band/roaming settings.")
            else:
                print("All Wi-Fi profiles are already at default band/roaming settings.")
            return 0

        if args.roaming:
            msg = backend.set_roaming(iface, args.roaming, backup_path)
            ok(msg)
            return 0

        if args.status or args.watch:
            def get_status_dict() -> dict:
                st = backend.status(iface, [])
                if not st.connected:
                    return {
                        "connected": False, "adapter": iface.description, "ssid": "", "band": "",
                        "channel": None, "bssid": "", "freq_mhz": 0, "signal": 0,
                        "rx_mbps": None, "tx_mbps": None,
                    }
                band_n = get_band(st.freq_mhz) if st.freq_mhz else "Unknown"
                ch = get_wifi_channel(st.freq_mhz) if st.freq_mhz else None
                return {
                    "connected": True,
                    "adapter": iface.description,
                    "ssid": format_safe_text(st.ssid),
                    "band": band_n,
                    "channel": ch,
                    "bssid": st.bssid,
                    "freq_mhz": st.freq_mhz,
                    "signal": st.signal,
                    "rx_mbps": st.rx_mbps,
                    "tx_mbps": st.tx_mbps,
                }

            if args.status:
                cur = get_status_dict()
                if args.json:
                    print(json.dumps({"os": "linux", "user": user, "is_root": root, "connection": cur}, indent=2))
                elif not cur["connected"]:
                    warn(f"Adapter '{cur['adapter']}' is currently disconnected.")
                else:
                    ch_s = f"Ch {cur['channel']}" if cur["channel"] is not None else "Ch ?"
                    rates = ""
                    if cur["rx_mbps"] is not None or cur["tx_mbps"] is not None:
                        rx_s = f"{cur['rx_mbps']:.1f}" if cur["rx_mbps"] is not None else "?"
                        tx_s = f"{cur['tx_mbps']:.1f}" if cur["tx_mbps"] is not None else "?"
                        rates = f" | RX {rx_s} / TX {tx_s} Mbps"
                    ok(f"Connected: {cur['ssid']} | {cur['band']} ({ch_s}) | BSSID {cur['bssid']} | Signal {cur['signal']}%{rates}")
                return 0

            # Watch mode
            ui_print(f"Watching Wi-Fi on '{iface.description}' every {args.interval}s (Ctrl+C to stop)...", "36")
            prev_band: Optional[str] = None
            prev_bssid: Optional[str] = None
            iteration = 0
            while args.count == 0 or iteration < args.count:
                iteration += 1
                ts = time.strftime("%H:%M:%S")
                cur = get_status_dict()
                event: Optional[str] = None
                if cur["connected"]:
                    if prev_bssid and (cur["bssid"] != prev_bssid or cur["band"] != prev_band):
                        event = f"ROAM DETECTED: {prev_band} ({prev_bssid}) -> {cur['band']} ({cur['bssid']})"
                    prev_band = cur["band"]
                    prev_bssid = cur["bssid"]
                else:
                    if prev_bssid:
                        event = f"DISCONNECTED from {prev_band} ({prev_bssid})"
                    prev_band = None
                    prev_bssid = None

                if args.json:
                    print(json.dumps({"timestamp": ts, "iteration": iteration, "connection": cur, "event": event}))
                else:
                    if cur["connected"]:
                        ch_s = f"Ch {cur['channel']}" if cur["channel"] is not None else "Ch ?"
                        print(f"[{ts}] {cur['ssid']} | {cur['band']} ({ch_s}) | {cur['bssid']} | {cur['signal']}%")
                    else:
                        print(ctext(f"[{ts}] Disconnected", "33"))
                    if event:
                        print(ctext(f"  >>> {event}", "35"))
                if args.count > 0 and iteration >= args.count:
                    break
                time.sleep(args.interval)
            return 0

        # Step 1: Scan available networks & access points.
        ui_print(f"Scanning available Wi-Fi networks on {iface.name} ({backend.name})...")
        aps = backend.scan(iface)
        if not aps:
            raise PickerError("No visible Wi-Fi networks found. Check Wi-Fi radio and antenna.")

        saved_profiles = backend.list_profiles(iface)
        saved_by_hex: Dict[str, List[SavedProfile]] = {}
        for sp in saved_profiles:
            saved_by_hex.setdefault(sp.ssid_hex, []).append(sp)

        # Group APs by SSID hex
        grouped: Dict[str, List[AccessPoint]] = {}
        for ap in aps:
            grouped.setdefault(ap.ssid_hex, []).append(ap)

        networks = sorted(
            grouped.items(),
            key=lambda kv: max(a.signal for a in kv[1]),
            reverse=True,
        )

        def describe_network(item: Tuple[str, List[AccessPoint]]) -> str:
            s_hex, ap_list = item
            bands = sorted({a.band for a in ap_list})
            ch_list = sorted({c for c in (get_wifi_channel(a.freq_mhz) for a in ap_list) if c is not None})
            max_sig = max(a.signal for a in ap_list)
            sec = ap_list[0].security or "Open"
            tag = "[Saved]" if s_hex in saved_by_hex else "[New]"
            ch_part = f" | Ch {','.join(str(c) for c in ch_list)}" if ch_list else ""
            return f"{tag} {format_safe_text(ap_list[0].ssid)} | {', '.join(bands)}{ch_part} | {sec} | strongest {max_sig}%"

        if args.scan_only:
            if args.json:
                json_nets = []
                for s_hex, ap_list in networks:
                    json_nets.append({
                        "ssid": format_safe_text(ap_list[0].ssid),
                        "ssid_hex": s_hex,
                        "saved": s_hex in saved_by_hex,
                        "security": ap_list[0].security or "Open",
                        "bands": sorted({a.band for a in ap_list}),
                        "strongest": max(a.signal for a in ap_list),
                        "access_points": [
                            {
                                "bssid": a.bssid,
                                "band": a.band,
                                "channel": get_wifi_channel(a.freq_mhz),
                                "freq_mhz": a.freq_mhz,
                                "signal": a.signal,
                                "in_use": a.in_use,
                            }
                            for a in sorted(ap_list, key=lambda x: x.signal, reverse=True)
                        ],
                    })
                print(json.dumps({"os": "linux", "adapter": iface.description, "count": len(json_nets), "networks": json_nets}, indent=2))
            else:
                for net in networks:
                    print(describe_network(net))
                print("Read-only scan complete; no settings changed.")
            return 0

        # Apply saved presets if requested.
        if args.apply_presets:
            presets = read_presets(presets_path)
            if not presets:
                raise PickerError(f"No saved presets found in '{presets_path}'. Save one with --save-preset --ssid <name> --band <band>.")
            matched_preset = None
            for _, ap_list in networks:
                if ap_list[0].ssid in presets:
                    matched_preset = presets[ap_list[0].ssid]
                    break
            if not matched_preset:
                raise PickerError("None of your saved SSID presets are visible in the current Wi-Fi scan.")
            args.ssid = matched_preset["ssid"]
            args.band = matched_preset["band"]
            if not args.mode:
                if matched_preset["mode"] in ("PreferBand", "BandOnly") and not root:
                    warn(
                        f"Preset for '{format_safe_text(args.ssid)}' specifies '{matched_preset['mode']}', "
                        "which requires root. Falling back to 'BssidOnly' for this session."
                    )
                    args.mode = "BssidOnly"
                else:
                    args.mode = matched_preset["mode"]
            info(f"Applying preset for '{format_safe_text(args.ssid)}': {args.band} ({args.mode})")

        # Step 2: Select Wi-Fi network.
        if args.ssid_hex:
            target_hex = args.ssid_hex.upper()
            selected_net = next((n for n in networks if n[0] == target_hex), None)
            if not selected_net:
                raise PickerError("Selected SSID hex was not found in the current Wi-Fi scan.")
            print(f"Selected network: {describe_network(selected_net)}")
        elif args.ssid:
            selected_net = next((n for n in networks if n[1][0].ssid == args.ssid), None)
            if not selected_net:
                selected_net = next((n for n in networks if args.ssid.lower() in n[1][0].ssid.lower()), None)
            if not selected_net:
                raise PickerError(f"Network '{format_safe_text(args.ssid)}' was not found in the current Wi-Fi scan.")
            print(f"Selected network: {describe_network(selected_net)}")
        else:
            selected_net = select_item(networks, "Select Wi-Fi network", describe_network)

        ssid_hex, net_aps = selected_net
        ssid_name = net_aps[0].ssid
        safe_ssid = format_safe_text(ssid_name)
        rep_ap = net_aps[0]

        # Step 3: Reuse saved profile or securely create one.
        matching_profiles = saved_by_hex.get(ssid_hex, [])
        if matching_profiles:
            profile = (
                matching_profiles[0]
                if len(matching_profiles) == 1
                else select_item(matching_profiles, "Select saved profile", lambda p: format_safe_text(p.name))
            )
            info(f"Using saved Linux Wi-Fi profile: {format_safe_text(profile.name)}")
        else:
            if rep_ap.is_enterprise:
                raise PickerError(
                    f"Network '{safe_ssid}' uses Enterprise (802.1X) authentication. "
                    "Connect once via your desktop NetworkManager settings, then rerun this tool."
                )
            if rep_ap.is_owe:
                print(f"Creating Enhanced Open (OWE) profile for '{safe_ssid}'...")
                profile = backend.create_profile(iface, rep_ap, None)
            elif rep_ap.is_secured:
                print(f"No saved profile found for '{safe_ssid}' ({rep_ap.security}).")
                try:
                    import getpass
                    password = getpass.getpass(f"Enter Wi-Fi password for '{safe_ssid}' (input is hidden): ")
                except (EOFError, KeyboardInterrupt):
                    raise CancelledError("Cancelled.")
                if len(password) < 8 or len(password) > 63:
                    raise PickerError("Wi-Fi passphrase must be between 8 and 63 characters.")
                profile = backend.create_profile(iface, rep_ap, password)
                ok(f"Profile saved securely for '{safe_ssid}'.")
            else:
                warn(f"Network '{safe_ssid}' is OPEN (unencrypted). Traffic on open Wi-Fi can be intercepted.")
                try:
                    confirm = input(f"Connect to unencrypted network '{safe_ssid}'? (Y/N): ").strip()
                except (EOFError, KeyboardInterrupt):
                    raise CancelledError("Cancelled open network connection.")
                if not re.match(r"^y(es)?$", confirm, re.IGNORECASE):
                    raise CancelledError("Cancelled open network connection.")
                profile = backend.create_profile(iface, rep_ap, None)

        # Step 4: Select band & access point.
        by_band: Dict[str, List[AccessPoint]] = {}
        for ap in net_aps:
            by_band.setdefault(ap.band, []).append(ap)
        band_groups = sorted(by_band.items(), key=lambda kv: kv[0])

        def describe_ap(ap: AccessPoint) -> str:
            ch = get_wifi_channel(ap.freq_mhz)
            ch_s = f"Ch {ch} ({ap.freq_mhz} MHz)" if ch is not None else f"{ap.freq_mhz} MHz"
            return f"{ap.bssid} | {ch_s} | {ap.signal}%"

        print()
        info(f"Available bands for '{safe_ssid}':")
        describe_band = lambda kv: f"{kv[0]} | {len(kv[1])} access point(s) | strongest {max(a.signal for a in kv[1])}%"

        if args.auto_best:
            best_ap = select_best_band_ap(net_aps, min_signal=args.min_signal)
            if not best_ap:
                raise PickerError("No access points available for --auto-best.")
            target = best_ap
            band_name = best_ap.band
            info(f"Auto-best selected: {band_name} | {describe_ap(target)}")
        else:
            if args.band:
                norm_band = resolve_band_name(args.band)
                selected_band = next(
                    (bg for bg in band_groups if bg[0] == norm_band or norm_band.lower() in bg[0].lower()),
                    None,
                )
                if not selected_band:
                    observed = ", ".join(bg[0] for bg in band_groups)
                    raise PickerError(f"Band '{args.band}' is not observed for '{safe_ssid}'. Observed: {observed}")
                print(f"Selected band: {describe_band(selected_band)}")
            else:
                selected_band = select_item(band_groups, "Select band to fix to", describe_band)

            band_name, band_aps = selected_band
            sorted_aps = sorted(band_aps, key=lambda a: a.signal, reverse=True)
            if (args.ssid or args.ssid_hex) and args.band:
                target = sorted_aps[0]
                print(f"Selected access point: {describe_ap(target)}")
            else:
                target = select_item(sorted_aps, "Select access point", describe_ap)

        # Step 5: Choose band-fixing mode (RBAC-filtered).
        options = [
            ("BssidOnly", f"Fix to {band_name} access point for this session (standard user mode)"),
        ]
        if root:
            options.append(("PreferBand", f"Prefer {band_name} permanently on this profile (fallback allowed; Root)"))
            options.append(("BandOnly", f"Lock to {band_name} / BSSID permanently on this profile (strict; Root)"))
        else:
            print(ctext("Note: Permanent modes (PreferBand / BandOnly) require root (run with sudo).", "33"))

        if args.mode:
            choice = next((o for o in options if o[0] == args.mode), None)
            if not choice:
                raise PickerError(f"Mode '{args.mode}' is not available for the current user role.")
            print(f"Selected mode: {choice[1]}")
        elif args.auto_best:
            choice = options[0]
            print(f"Selected mode: {choice[1]}")
        else:
            choice = select_item(options, "Select band fixing mode", lambda o: o[1])

        mode_key = choice[0]
        if args.save_preset:
            presets = read_presets(presets_path)
            presets[ssid_name] = {
                "ssid": ssid_name,
                "band": band_name,
                "mode": mode_key,
                "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            write_presets(presets, presets_path)
            ok(f"Saved preset: '{safe_ssid}' -> {band_name} ({mode_key})")

        if mode_key != "BssidOnly":
            print("Applying permanent Linux Wi-Fi profile band settings...")
            backend.apply_band_policy(iface, profile, band_name, target.bssid, mode_key, backup_path)

        # Step 6: Connect and verify.
        print(f"Connecting to '{safe_ssid}' on {band_name} ({target.bssid})...")
        connected = backend.connect(iface, profile, target.bssid, pin_bssid=(mode_key == "BssidOnly"))
        if not connected:
            raise PickerError("Connection command failed. Check password, signal strength, or NetworkManager logs.")

        status = backend.status(iface, aps)
        if status.connected:
            actual_band = get_band(status.freq_mhz) if status.freq_mhz else "Unknown band"
            actual_ch = get_wifi_channel(status.freq_mhz) if status.freq_mhz else None
            ch_tag = f" (Ch {actual_ch})" if actual_ch is not None else ""
            matched = actual_band == band_name
            rates = ""
            if status.rx_mbps is not None or status.tx_mbps is not None:
                rx_s = f"{status.rx_mbps:.1f}" if status.rx_mbps is not None else "?"
                tx_s = f"{status.tx_mbps:.1f}" if status.tx_mbps is not None else "?"
                rates = f" | RX {rx_s} / TX {tx_s} Mbps"
            msg = (
                f"Connected and verified: {safe_ssid} | {actual_band}{ch_tag} | "
                f"BSSID {status.bssid} | Signal {status.signal}%{rates}"
            )
            if matched:
                ok(msg)
            else:
                warn(msg)
                warn(
                    f"Connected on {actual_band} instead of requested {band_name}. "
                    f"Run with sudo and --mode PreferBand or --mode BandOnly to enforce {band_name}."
                )
            if mode_key == "BssidOnly" and matched:
                print("Note: Session mode does not modify saved profile band settings; Linux may roam on reconnect.")
            return 0

        warn("Could not verify Wi-Fi connection status. Check 'nmcli dev status' or 'iw dev'.")
        return 1

    except CancelledError as exc:
        print(str(exc))
        return 130
    except AccessDeniedError as exc:
        err(str(exc))
        return 1
    except PickerError as exc:
        err(str(exc))
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130


if __name__ == "__main__":
    sys.exit(main())

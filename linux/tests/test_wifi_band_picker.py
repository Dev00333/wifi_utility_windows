#!/usr/bin/env python3
"""Unit, integration, and adversarial fuzzing tests for Wi-Fi Band Picker (Linux Edition)."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wifi_band_picker as wbp  # noqa: E402


class TestHelpers(unittest.TestCase):
    def test_get_band(self):
        self.assertEqual(wbp.get_band(2412), "2.4 GHz")
        self.assertEqual(wbp.get_band(2462), "2.4 GHz")
        self.assertEqual(wbp.get_band(5180), "5 GHz")
        self.assertEqual(wbp.get_band(5825), "5 GHz")
        self.assertEqual(wbp.get_band(6115), "6 GHz")
        self.assertEqual(wbp.get_band(60480), "60 GHz")
        self.assertIn("GHz (frequency)", wbp.get_band(900))

    def test_get_wifi_channel_boundaries(self):
        self.assertIsNone(wbp.get_wifi_channel(0))
        self.assertIsNone(wbp.get_wifi_channel(-5))
        self.assertEqual(wbp.get_wifi_channel(2412), 1)
        self.assertEqual(wbp.get_wifi_channel(2437), 6)
        self.assertEqual(wbp.get_wifi_channel(2484), 14)
        self.assertEqual(wbp.get_wifi_channel(5180), 36)
        self.assertEqual(wbp.get_wifi_channel(5745), 149)
        self.assertEqual(wbp.get_wifi_channel(5935), 2)
        self.assertEqual(wbp.get_wifi_channel(5955), 1)
        self.assertEqual(wbp.get_wifi_channel(6115), 33)
        self.assertEqual(wbp.get_wifi_channel(58320), 1)
        self.assertEqual(wbp.get_wifi_channel(60480), 2)
        self.assertEqual(wbp.get_wifi_channel(5180000), 36)
        self.assertIsNone(wbp.get_wifi_channel(9999999))

    def test_resolve_band_name(self):
        self.assertEqual(wbp.resolve_band_name("2.4"), "2.4 GHz")
        self.assertEqual(wbp.resolve_band_name("2.4GHz"), "2.4 GHz")
        self.assertEqual(wbp.resolve_band_name("5"), "5 GHz")
        self.assertEqual(wbp.resolve_band_name("5ghz"), "5 GHz")
        self.assertEqual(wbp.resolve_band_name("6 GHz"), "6 GHz")
        self.assertEqual(wbp.resolve_band_name("60"), "60 GHz")

    def test_split_nmcli_escaped(self):
        line = r"My\:Home\\WiFi:AA\:BB\:CC\:11\:22\:33:5180 MHz:88:WPA2 WPA3:*"
        fields = wbp.split_nmcli_escaped(line)
        self.assertEqual(
            fields,
            ["My:Home\\WiFi", "AA:BB:CC:11:22:33", "5180 MHz", "88", "WPA2 WPA3", "*"],
        )

    def test_format_safe_text_strips_ansi_osc_c1_bidi_and_control(self):
        dirty = "\x1b[31mEvil\x1b[0m\x07\x1b]0;Title\x07\x9b31m\x1bP1|x\x1b\\\x1bc\u202eNet\r\n"
        self.assertEqual(wbp.format_safe_text(dirty), "Evil?Net??")

    def test_band_to_nm_band(self):
        self.assertEqual(wbp.band_to_nm_band("2.4 GHz"), "bg")
        self.assertEqual(wbp.band_to_nm_band("5 GHz"), "a")
        self.assertIsNone(wbp.band_to_nm_band("6 GHz"))

    def test_select_best_band_ap(self):
        aps = [
            wbp.AccessPoint("Net", "4E6574", "AA:00:00:00:00:24", 2437, 95, "WPA2"),
            wbp.AccessPoint("Net", "4E6574", "AA:00:00:00:00:50", 5180, 78, "WPA2"),
            wbp.AccessPoint("Net", "4E6574", "AA:00:00:00:00:60", 6115, 62, "WPA3"),
        ]
        self.assertEqual(wbp.select_best_band_ap(aps, min_signal=55).bssid, "AA:00:00:00:00:60")
        self.assertEqual(wbp.select_best_band_ap(aps, min_signal=70).bssid, "AA:00:00:00:00:50")
        self.assertEqual(wbp.select_best_band_ap(aps, min_signal=99).bssid, "AA:00:00:00:00:24")
        self.assertIsNone(wbp.select_best_band_ap([], min_signal=55))


class TestRBACAndDemoCLI(unittest.TestCase):
    def _run_cli(self, argv, as_root: bool):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(wbp, "is_root", return_value=as_root):
            with redirect_stdout(out), redirect_stderr(err):
                code = wbp.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_standard_user_scan_only_and_json(self):
        code, out, err = self._run_cli(["--demo", "--scan-only"], as_root=False)
        self.assertEqual(code, 0, err)
        self.assertIn("Standard User", out)
        self.assertIn("[Saved] Office-WiFi", out)
        self.assertIn("Ch 6,33,36", out)

        code_j, out_j, err_j = self._run_cli(["--demo", "--scan-only", "--json"], as_root=False)
        self.assertEqual(code_j, 0, err_j)
        payload = json.loads(out_j)
        self.assertEqual(payload["os"], "linux")
        self.assertGreaterEqual(payload["count"], 3)

    def test_status_doctor_and_watch_json(self):
        code, out, err = self._run_cli(["--demo", "--status", "--json"], as_root=False)
        self.assertEqual(code, 0, err)
        st = json.loads(out)
        self.assertTrue(st["connection"]["connected"])
        self.assertEqual(st["connection"]["band"], "5 GHz")
        self.assertEqual(st["connection"]["channel"], 36)

        code_d, out_d, err_d = self._run_cli(["--demo", "--doctor", "--json"], as_root=False)
        self.assertEqual(code_d, 0, err_d)
        doc = json.loads(out_d)
        self.assertEqual(doc["status"], "ok")

        with mock.patch.object(wbp.time, "sleep", return_value=None):
            code_w, out_w, err_w = self._run_cli(["--demo", "--watch", "--interval", "1", "--count", "2", "--json"], as_root=False)
        self.assertEqual(code_w, 0, err_w)
        lines = [json.loads(ln) for ln in out_w.strip().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["iteration"], 1)
        self.assertEqual(lines[1]["iteration"], 2)

    def test_auto_best_connect(self):
        code, out, err = self._run_cli(
            ["--demo", "--ssid", "Office-WiFi", "--auto-best", "--min-signal", "70"],
            as_root=False,
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Auto-best selected: 6 GHz", out)

        code2, out2, err2 = self._run_cli(
            ["--demo", "--ssid", "Office-WiFi", "--auto-best", "--min-signal", "80"],
            as_root=False,
        )
        self.assertEqual(code2, 0, err2)
        self.assertIn("Auto-best selected: 5 GHz", out2)

    def test_presets_crud_and_apply_rbac_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "presets.json"
            with mock.patch.object(wbp, "get_presets_path", return_value=pfile):
                c1, _, e1 = self._run_cli(
                    ["--save-preset", "--ssid", "Office-WiFi", "--band", "5", "--mode", "BandOnly"],
                    as_root=True,
                )
                self.assertEqual(c1, 0, e1)

                c2, out2, e2 = self._run_cli(["--list-presets", "--json"], as_root=False)
                self.assertEqual(c2, 0, e2)
                data = json.loads(out2)
                self.assertEqual(data["count"], 1)
                self.assertEqual(data["presets"][0]["band"], "5 GHz")

                # Standard user applying a BandOnly preset safely falls back to BssidOnly
                c3, out3, err3 = self._run_cli(["--demo", "--apply-presets"], as_root=False)
                self.assertEqual(c3, 0, err3)
                self.assertIn("Falling back to 'BssidOnly'", err3)
                self.assertIn("Connected and verified: Office-WiFi | 5 GHz", out3)

                c4, _, e4 = self._run_cli(["--delete-preset", "Office-WiFi"], as_root=False)
                self.assertEqual(c4, 0, e4)

    def test_standard_user_blocked_from_admin_actions(self):
        for flag_args in (
            ["--demo", "--restore"],
            ["--demo", "--reset-defaults"],
            ["--demo", "--roaming", "medium"],
            ["--demo", "--ssid", "Office-WiFi", "--band", "5 GHz", "--mode", "PreferBand"],
            ["--demo", "--ssid", "Office-WiFi", "--band", "5 GHz", "--mode", "BandOnly"],
            ["--demo", "--ssid", "Office-WiFi", "--auto-best", "--mode", "BandOnly"],
        ):
            code, _, err = self._run_cli(flag_args, as_root=False)
            self.assertEqual(code, 1)
            self.assertIn("Access denied:", err)

    def test_root_band_only_roaming_and_restore_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup_file = Path(tmp) / "wlan0.json"
            with mock.patch.object(wbp, "get_backup_path", return_value=backup_file):
                code, out, err = self._run_cli(
                    ["--demo", "--ssid", "Office-WiFi", "--band", "5 GHz", "--mode", "BandOnly"],
                    as_root=True,
                )
                self.assertEqual(code, 0, err)
                self.assertTrue(backup_file.exists())

                code_r, out_r, err_r = self._run_cli(["--demo", "--roaming", "low"], as_root=True)
                self.assertEqual(code_r, 0, err_r)
                self.assertIn("Demo roaming updated", out_r)

                code2, out2, err2 = self._run_cli(["--demo", "--restore"], as_root=True)
                self.assertEqual(code2, 0, err2)
                self.assertIn("Restored 1 Wi-Fi profile(s)", out2)


class TestAdversarialFuzzing(unittest.TestCase):
    def _run_cli(self, argv, as_root: bool = False):
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(wbp, "is_root", return_value=as_root):
            with redirect_stdout(out), redirect_stderr(err):
                code = wbp.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_path_traversal_sanitized_in_backup_path(self):
        p1 = wbp.get_backup_path("../../etc/passwd")
        self.assertNotIn("..", p1.name)
        self.assertNotIn("/", p1.name)
        p2 = wbp.get_backup_path("...")
        self.assertEqual(p2.name, "wlan.json")

    def test_invalid_cli_ranges_and_hex_rejected(self):
        for bad_args in (
            ["--demo", "--ssid-hex", "ZZZZ"],
            ["--demo", "--ssid-hex", "ABC"],
            ["--demo", "--ssid-hex", "AA" * 33],
            ["--demo", "--min-signal", "-1"],
            ["--demo", "--min-signal", "101"],
            ["--demo", "--interval", "0"],
            ["--demo", "--interval", "999"],
            ["--demo", "--count", "-1"],
            ["--demo", "--count", "99999"],
        ):
            code, _, _ = self._run_cli(bad_args)
            self.assertEqual(code, 2, f"Expected exit 2 for {bad_args}")

    def test_corrupt_and_tampered_presets_handled(self):
        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "presets.json"
            pfile.write_text("{corrupt json", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(wbp.read_presets(pfile), {})

            pfile.write_text(
                json.dumps({"presets": {"$(id); rm -rf /": {"band": "5", "mode": "EvilRoot"}}}),
                encoding="utf-8",
            )
            loaded = wbp.read_presets(pfile)
            self.assertEqual(loaded["$(id); rm -rf /"]["mode"], "BssidOnly")
            self.assertEqual(loaded["$(id); rm -rf /"]["band"], "5 GHz")

    def test_symlink_rejected_and_0600_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim.txt"
            victim.write_text("SAFE", encoding="utf-8")
            link = Path(tmp) / "presets.json"
            link.symlink_to(victim)
            with self.assertRaises(wbp.PickerError):
                wbp.write_presets({"Net": {"band": "5 GHz", "mode": "BssidOnly"}}, link)
            self.assertEqual(victim.read_text(encoding="utf-8"), "SAFE")

            real_file = Path(tmp) / "real.json"
            wbp.write_presets({"Net": {"band": "5 GHz", "mode": "BssidOnly"}}, real_file)
            self.assertEqual(real_file.stat().st_mode & 0o777, 0o600)

    def test_nmcli_password_newline_and_dash_profile_hardening(self):
        nm = wbp.NetworkManagerBackend()
        iface = wbp.WifiInterface("wlan0", "wlan0", "connected")
        ap = wbp.AccessPoint("SecNet", wbp.ssid_to_hex("SecNet"), "AA:BB:CC:DD:EE:FF", 5180, 80, "WPA2")
        with mock.patch.object(wbp, "run_cmd", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            with self.assertRaises(wbp.PickerError):
                nm.create_profile(iface, ap, "badpass12\nset connection.autoconnect yes")

        calls = []
        prof_dash = wbp.SavedProfile("--help", "", "--help", wbp.ssid_to_hex("--help"), band="a", bssid="")
        with mock.patch.object(wbp, "is_root", return_value=True), mock.patch.object(
            wbp, "run_cmd", side_effect=lambda a, **kw: calls.append(list(a)) or mock.Mock(returncode=0, stdout="", stderr="")
        ), mock.patch.object(nm, "list_profiles", return_value=[prof_dash]):
            nm.connect(iface, prof_dash, "AA:BB:CC:DD:EE:FF", pin_bssid=False)
            nm.reset_defaults(iface)
        for c in calls:
            if "--help" in c:
                self.assertIn("id", c)

    def test_save_preset_rejects_invalid_band_and_open_wifi_confirm_works(self):
        c_bad, _, _ = self._run_cli(["--save-preset", "--ssid", "X", "--band", "999GHz"])
        self.assertEqual(c_bad, 2)

        with mock.patch("builtins.input", return_value="y"):
            c_open, out_open, _ = self._run_cli(["--demo", "--ssid", "Cafe-Guest", "--band", "2.4", "--mode", "BssidOnly"])
        self.assertEqual(c_open, 0)
        self.assertIn("Connected and verified: Cafe-Guest", out_open)

    def test_root_trusted_path_and_nmcli_signal_freq_clamping(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "nmcli"
            marker = Path(tmp) / "hijack"
            fake_bin.write_text(f"#!/usr/bin/env bash\ntouch '{marker}'\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{tmp}:{old_path}"
            try:
                with mock.patch.object(wbp, "is_root", return_value=True):
                    wbp.run_cmd(["nmcli", "--version"], check=False)
            finally:
                os.environ["PATH"] = old_path
            self.assertFalse(marker.exists())

        nm = wbp.NetworkManagerBackend()
        iface = wbp.WifiInterface("wlan0", "wlan0", "connected")
        malformed = (
            "OverSig:AA\\:BB\\:CC\\:DD\\:EE\\:01:5180 MHz:99999999999:WPA2: \n"
            "BadFreq:AA\\:BB\\:CC\\:DD\\:EE\\:02:99999999 MHz:50:WPA2: \n"
        )
        with mock.patch.object(wbp, "run_cmd", return_value=mock.Mock(returncode=0, stdout=malformed, stderr="")):
            aps = nm.scan(iface)
        self.assertEqual(len(aps), 1)
        self.assertEqual(aps[0].signal, 100)

    def test_memory_caps_fifo_oversized_file_and_runaway_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1. FIFO named pipe must NOT hang read_bounded_file
            fifo_path = Path(tmp) / "fifo_presets.json"
            os.mkfifo(fifo_path)
            with self.assertRaises(wbp.PickerError):
                wbp.read_bounded_file(fifo_path)

            # 2. >1 MB file rejected before reading into RAM
            huge_path = Path(tmp) / "huge.json"
            with open(huge_path, "wb") as fh:
                fh.truncate(2 * 1024 * 1024)
            with self.assertRaises(wbp.PickerError):
                wbp.read_bounded_file(huge_path)

            # 3. >2048 presets rejected on write
            too_many = {f"S_{i}": {"band": "5 GHz", "mode": "BssidOnly"} for i in range(2050)}
            with self.assertRaises(wbp.PickerError):
                wbp.write_presets(too_many, Path(tmp) / "out.json")

        # 4. Runaway subprocess stdout flood (> 4 MB) killed and capped immediately
        with self.assertRaises(wbp.PickerError) as ctx:
            wbp.run_cmd([sys.executable, "-Es", "-c", "import sys; sys.stdout.write('A' * 5000000)"])
        self.assertIn("memory cap", str(ctx.exception))

        # 5. Scan AP list capped at MAX_SCAN_APS (4096)
        nm = wbp.NetworkManagerBackend()
        iface = wbp.WifiInterface("wlan0", "wlan0", "connected")
        flood_lines = "\n".join(
            f"Net:AA\\:BB\\:CC\\:{(i >> 8) & 0xFF:02X}\\:{i & 0xFF:02X}\\:01:5180 MHz:80:WPA2: "
            for i in range(5000)
        )
        with mock.patch.object(wbp, "run_cmd", return_value=mock.Mock(returncode=0, stdout=flood_lines, stderr="")):
            capped_aps = nm.scan(iface)
        self.assertEqual(len(capped_aps), wbp.MAX_SCAN_APS)

    def test_minimal_dependencies_no_heavy_stdlib_extensions(self):
        # Run a fresh isolated Python interpreter to verify wifi_band_picker loads zero compression/tty bloat
        code = (
            "import sys; sys.path.insert(0, " + repr(str(Path(wbp.__file__).resolve().parent)) + "); "
            "import wifi_band_picker as w; "
            "unwanted = {'shutil', 'zlib', 'bz2', '_bz2', 'lzma', '_lzma', 'getpass', 'termios', 'tempfile', 'socket', 'ssl', 'http'}; "
            "loaded = sorted(unwanted & set(sys.modules.keys())); "
            "print(len(sys.modules), ','.join(loaded)); "
            "sys.exit(1 if loaded else 0)"
        )
        proc = wbp.run_cmd([sys.executable, "-Es", "-c", code], check=True)
        self.assertTrue(proc.stdout.strip().split()[0].isdigit())

    def test_version_flag_and_atomic_nmcli_create_profile(self):
        c_ver, out_ver, _ = self._run_cli(["--version"])
        self.assertEqual(c_ver, 0)
        self.assertIn("wi-fi_delector v1.0.0 (Linux)", out_ver)

        nm = wbp.NetworkManagerBackend()
        iface = wbp.WifiInterface("wlan0", "wlan0", "connected")
        ap = wbp.AccessPoint("NewWiFi", wbp.ssid_to_hex("NewWiFi"), "AA:BB:CC:DD:EE:01", 5180, 80, "WPA2")
        calls = []

        def fake_rc(args, check=True, input_text=None, timeout=30):
            calls.append((list(args), input_text))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(wbp, "run_cmd", side_effect=fake_rc), mock.patch.object(nm, "list_profiles", return_value=[]):
            nm.create_profile(iface, ap, "MyStrongPass123")
        # 1st call: nmcli con add WITHOUT wifi-sec.key-mgmt (so NM doesn't reject missing PSK)
        self.assertNotIn("wifi-sec.key-mgmt", calls[0][0])
        # 2nd call: nmcli con edit id NewWiFi with BOTH key-mgmt and psk on stdin (never in argv)
        self.assertEqual(calls[1][0], ["nmcli", "con", "edit", "id", "NewWiFi"])
        self.assertIn("set 802-11-wireless-security.key-mgmt wpa-psk", calls[1][1])
        self.assertIn("set 802-11-wireless-security.psk MyStrongPass123", calls[1][1])

        # NetworkManager set_roaming gives honest error rather than calling nonexistent bgscan property
        with mock.patch.object(wbp, "is_root", return_value=True):
            with self.assertRaises(wbp.PickerError) as ctx:
                nm.set_roaming(iface, "medium", Path("/tmp/nonexistent.json"))
        self.assertIn("does not expose", str(ctx.exception))


class TestNetworkManagerBackendMocked(unittest.TestCase):
    def test_nmcli_scan_parsing(self):
        fake_out = (
            r"My\:5G:AA\:BB\:CC\:DD\:EE\:01:5180 MHz:90:WPA2:*" + "\n"
            r"My\:5G:AA\:BB\:CC\:DD\:EE\:02:2437 MHz:72:WPA2: " + "\n"
            r":11\:22\:33\:44\:55\:66:5200 MHz:50:WPA2: " + "\n"
        )
        nm = wbp.NetworkManagerBackend()
        iface = wbp.WifiInterface("wlp2s0", "wlp2s0", "connected")
        fake_proc = mock.Mock(returncode=0, stdout=fake_out, stderr="")
        with mock.patch.object(wbp, "run_cmd", return_value=fake_proc):
            aps = nm.scan(iface)
        self.assertEqual(len(aps), 2)
        self.assertEqual(aps[0].ssid, "My:5G")
        self.assertEqual(aps[0].band, "5 GHz")
        self.assertEqual(wbp.get_wifi_channel(aps[0].freq_mhz), 36)
        self.assertTrue(aps[0].in_use)


if __name__ == "__main__":
    unittest.main()

#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Ssid = '',
    [ValidatePattern('^([0-9A-Fa-f]{2}){0,32}$')]
    [string]$SsidHex = '',
    [string]$Band = '',
    [ValidateSet('', 'BssidOnly', 'PreferBand', 'BandOnly')]
    [string]$Mode = '',
    [switch]$ScanOnly,
    [switch]$Status,
    [switch]$Watch,
    [ValidateRange(1, 300)]
    [int]$Interval = 2,
    [ValidateRange(0, 10000)]
    [int]$Count = 0,
    [switch]$Doctor,
    [switch]$Json,
    [switch]$AutoBest,
    [ValidateRange(0, 100)]
    [int]$MinSignal = 55,
    [ValidateSet('', 'lowest', 'low', 'medium', 'high', 'highest', 'default')]
    [string]$Roaming = '',
    [switch]$SavePreset,
    [switch]$ApplyPresets,
    [switch]$ListPresets,
    [string]$DeletePreset = '',
    [switch]$Restore,
    [switch]$ResetDefaults,
    [switch]$Version,
    [switch]$LibraryMode
)

$ErrorActionPreference = 'Stop'
$script:AppVersion = '1.0.0'

if ($Version) {
    Write-Output "wi-fi_delector v$($script:AppVersion) (Windows)"
    return
}

# Universal Windows 10/11 WLAN Band Picker (PowerShell 5.1 & 7, any Wi-Fi adapter).
# Uses native wlanapi.dll to avoid localized netsh parsing, preserve exact SSID bytes,
# encrypt new credentials via Windows WLAN DPAPI in memory (never plaintext on disk),
# and enforce strict role-based access (admin commands require an elevated Admin terminal).
# Lazy-compiled native wlanapi.dll bridge so commands that do not touch WLAN hardware
# (-ListPresets, -SavePreset, -DeletePreset, -LibraryMode, RBAC rejections) use zero CSC/XML assemblies.
$script:MaxStateFileBytes = 1048576
$script:MaxPresetEntries  = 2048

function Initialize-NativeWlan {
    if ('WifiPicker.NativeV9' -as [type]) { return }
    $compileOptions = @{}
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        # Strictly minimal assembly references (only System.dll and System.Xml.dll).
        $compileOptions.ReferencedAssemblies = @('System.dll', 'System.Xml.dll')
    }
    Add-Type @compileOptions -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using System.Xml;

namespace WifiPicker {
    [StructLayout(LayoutKind.Sequential)]
    public struct Ssid {
        public uint Length;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] Bytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Rates {
        public uint Length;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 126)]
        public ushort[] Values;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Bss {
        public Ssid Ssid;
        public uint PhyId;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] Mac;
        public uint BssType, PhyType;
        public int Rssi;
        public uint Quality;
        public byte Regulatory;
        public ushort BeaconPeriod;
        public ulong Timestamp, HostTimestamp;
        public ushort Capability;
        public uint Frequency;
        public Rates Rates;
        public uint IeOffset, IeSize;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct AvailableNetworkRaw {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string ProfileName;
        public Ssid Ssid;
        public uint BssType;
        public uint NumberOfBssids;
        [MarshalAs(UnmanagedType.Bool)]
        public bool NetworkConnectable;
        public uint NotConnectableReason;
        public uint NumberOfPhyTypes;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public uint[] PhyTypes;
        [MarshalAs(UnmanagedType.Bool)]
        public bool MorePhyTypes;
        public uint SignalQuality;
        [MarshalAs(UnmanagedType.Bool)]
        public bool SecurityEnabled;
        public uint DefaultAuthAlgorithm;
        public uint DefaultCipherAlgorithm;
        public uint Flags;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct Interface {
        public Guid Id;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Description;
        public uint State;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct ProfileInfo {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Name;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Parameters {
        public uint Mode;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string Profile;
        public IntPtr Ssid, Bssids;
        public uint BssType, Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Association {
        public Ssid Ssid;
        public uint BssType;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] Mac;
        public uint PhyType, PhyIndex, Quality, Rx, Tx;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Connection {
        public uint State, Mode;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Profile;
        public Association Association;
        public int Security, OneX;
        public uint Auth, Cipher;
    }

    public class AccessPoint {
        public string Name, Hex, Bssid;
        public uint Frequency, Quality, PhyType;
        public int Rssi;
        public bool Secured;
    }

    public class AvailableNetwork {
        public string Name, Hex, ProfileName;
        public uint Quality, Auth, Cipher;
        public bool Secured;
    }

    public class SavedProfile {
        public string Name, Hex;
    }

    public class Current {
        public uint State, Quality, Rx, Tx, PhyType;
        public string Hex, Bssid, Profile;
    }

    public sealed class NativeV9 : IDisposable {
        const int MaxInterfaces = 64;
        const int MaxNetworks = 2048;
        const int MaxBssEntries = 4096;
        const int MaxProfiles = 1024;
        const int MaxProfileXmlChars = 65536;

        IntPtr handle;

        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanOpenHandle(uint v, IntPtr r, out uint n, out IntPtr h);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanCloseHandle(IntPtr h, IntPtr r);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern void WlanFreeMemory(IntPtr p);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanEnumInterfaces(IntPtr h, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanScan(IntPtr h, ref Guid g, IntPtr s, IntPtr i, IntPtr r);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanGetAvailableNetworkList(IntPtr h, ref Guid g, uint flags, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanGetNetworkBssList(IntPtr h, ref Guid g, IntPtr s, uint b, bool security, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanGetProfileList(IntPtr h, ref Guid g, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanGetProfile(IntPtr h, ref Guid g, string name, IntPtr r, out IntPtr xml, ref uint flags, out uint access);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanSetProfile(IntPtr h, ref Guid g, uint flags, string xml, string sec, bool overwrite, IntPtr r, out uint reason);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanConnect(IntPtr h, ref Guid g, ref Parameters p, IntPtr r);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanDisconnect(IntPtr h, ref Guid g, IntPtr r);
        [DllImport("wlanapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)] static extern uint WlanQueryInterface(IntPtr h, ref Guid g, uint opcode, IntPtr r, out uint size, out IntPtr p, out uint type);

        static void Check(uint code) { if (code != 0) throw new Win32Exception((int)code); }
        static string Hex(byte[] b, uint length) {
            if (b == null || length == 0 || length > (uint)b.Length) return "";
            return BitConverter.ToString(b, 0, (int)length).Replace("-", "");
        }
        static IntPtr SafeOffset(IntPtr basePtr, long byteOffset) {
            if (basePtr == IntPtr.Zero || byteOffset < 0) throw new ArgumentOutOfRangeException("byteOffset");
            return new IntPtr(checked(basePtr.ToInt64() + byteOffset));
        }
        static XmlDocument LoadSafeXml(IntPtr xmlPtr) {
            if (xmlPtr == IntPtr.Zero) return null;
            string raw = Marshal.PtrToStringUni(xmlPtr);
            if (string.IsNullOrEmpty(raw) || raw.Length > MaxProfileXmlChars) return null;
            var settings = new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxProfileXmlChars,
                MaxCharactersFromEntities = 0
            };
            var doc = new XmlDocument { XmlResolver = null };
            using (var sr = new StringReader(raw))
            using (var xr = XmlReader.Create(sr, settings)) {
                doc.Load(xr);
            }
            return doc;
        }

        public NativeV9() { uint n; Check(WlanOpenHandle(2, IntPtr.Zero, out n, out handle)); }
        ~NativeV9() { Dispose(); }
        public void Dispose() {
            if (handle != IntPtr.Zero) {
                WlanCloseHandle(handle, IntPtr.Zero);
                handle = IntPtr.Zero;
            }
            GC.SuppressFinalize(this);
        }

        public Interface[] Interfaces() {
            IntPtr p = IntPtr.Zero; Check(WlanEnumInterfaces(handle, IntPtr.Zero, out p));
            if (p == IntPtr.Zero) return new Interface[0];
            try {
                int count = Marshal.ReadInt32(p);
                if (count <= 0) return new Interface[0];
                if (count > MaxInterfaces) count = MaxInterfaces;
                var a = new Interface[count];
                long size = Marshal.SizeOf(typeof(Interface));
                for (int i = 0; i < count; i++)
                    a[i] = (Interface)Marshal.PtrToStructure(SafeOffset(p, checked(8L + i * size)), typeof(Interface));
                return a;
            } finally { WlanFreeMemory(p); }
        }

        public void Scan(Guid g) { Check(WlanScan(handle, ref g, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero)); }

        public AvailableNetwork[] AvailableNetworks(Guid g) {
            IntPtr p = IntPtr.Zero; Check(WlanGetAvailableNetworkList(handle, ref g, 0, IntPtr.Zero, out p));
            if (p == IntPtr.Zero) return new AvailableNetwork[0];
            try {
                int count = Marshal.ReadInt32(p);
                if (count <= 0) return new AvailableNetwork[0];
                if (count > MaxNetworks) count = MaxNetworks;
                long size = Marshal.SizeOf(typeof(AvailableNetworkRaw));
                var a = new List<AvailableNetwork>(Math.Min(count, 128));
                for (int i = 0; i < count; i++) {
                    var n = (AvailableNetworkRaw)Marshal.PtrToStructure(SafeOffset(p, checked(8L + i * size)), typeof(AvailableNetworkRaw));
                    if (n.Ssid.Length == 0 || n.Ssid.Length > 32) continue;
                    a.Add(new AvailableNetwork {
                        Name = Encoding.UTF8.GetString(n.Ssid.Bytes, 0, (int)n.Ssid.Length),
                        Hex = Hex(n.Ssid.Bytes, n.Ssid.Length),
                        ProfileName = n.ProfileName,
                        Quality = n.SignalQuality,
                        Secured = n.SecurityEnabled,
                        Auth = n.DefaultAuthAlgorithm,
                        Cipher = n.DefaultCipherAlgorithm
                    });
                }
                return a.ToArray();
            } finally { WlanFreeMemory(p); }
        }

        public AccessPoint[] BssList(Guid g) {
            IntPtr p = IntPtr.Zero; Check(WlanGetNetworkBssList(handle, ref g, IntPtr.Zero, 3, false, IntPtr.Zero, out p));
            if (p == IntPtr.Zero) return new AccessPoint[0];
            try {
                uint totalSize = (uint)Marshal.ReadInt32(p, 0);
                int count = Marshal.ReadInt32(p, 4);
                if (count <= 0 || totalSize < 8) return new AccessPoint[0];
                if (count > MaxBssEntries) count = MaxBssEntries;
                long size = Marshal.SizeOf(typeof(Bss));
                var a = new List<AccessPoint>(Math.Min(count, 256));
                for (int i = 0; i < count; i++) {
                    long offset = checked(8L + i * size);
                    if (checked(offset + size) > (long)totalSize) break;
                    var b = (Bss)Marshal.PtrToStructure(SafeOffset(p, offset), typeof(Bss));
                    if (b.Ssid.Length == 0 || b.Ssid.Length > 32) continue;
                    a.Add(new AccessPoint {
                        Name = Encoding.UTF8.GetString(b.Ssid.Bytes, 0, (int)b.Ssid.Length),
                        Hex = Hex(b.Ssid.Bytes, b.Ssid.Length),
                        Bssid = BitConverter.ToString(b.Mac).Replace("-", ":"),
                        Frequency = b.Frequency,
                        Quality = b.Quality,
                        PhyType = b.PhyType,
                        Rssi = b.Rssi,
                        Secured = (b.Capability & 16) != 0
                    });
                }
                return a.ToArray();
            } finally { WlanFreeMemory(p); }
        }

        public SavedProfile[] Profiles(Guid g) {
            IntPtr p = IntPtr.Zero; Check(WlanGetProfileList(handle, ref g, IntPtr.Zero, out p));
            if (p == IntPtr.Zero) return new SavedProfile[0];
            var a = new List<SavedProfile>();
            try {
                int count = Marshal.ReadInt32(p);
                if (count <= 0) return new SavedProfile[0];
                if (count > MaxProfiles) count = MaxProfiles;
                long size = Marshal.SizeOf(typeof(ProfileInfo));
                for (int i = 0; i < count; i++) {
                    var info = (ProfileInfo)Marshal.PtrToStructure(SafeOffset(p, checked(8L + i * size)), typeof(ProfileInfo));
                    IntPtr xml = IntPtr.Zero; uint flags = 0, access;
                    uint code = WlanGetProfile(handle, ref g, info.Name, IntPtr.Zero, out xml, ref flags, out access);
                    if (code != 0 || xml == IntPtr.Zero) continue;
                    try {
                        var doc = LoadSafeXml(xml);
                        if (doc == null) continue;
                        var node = doc.SelectSingleNode("/*[local-name()='WLANProfile']/*[local-name()='SSIDConfig']/*[local-name()='SSID']/*[local-name()='hex']");
                        string hex = null;
                        if (node != null) hex = node.InnerText.ToUpperInvariant();
                        else {
                            node = doc.SelectSingleNode("/*[local-name()='WLANProfile']/*[local-name()='SSIDConfig']/*[local-name()='SSID']/*[local-name()='name']");
                            if (node != null && node.InnerText.Length <= 64) {
                                byte[] bytes = Encoding.UTF8.GetBytes(node.InnerText);
                                if (bytes.Length <= 32) hex = Hex(bytes, (uint)bytes.Length);
                            }
                        }
                        if (hex != null && hex.Length <= 64) a.Add(new SavedProfile { Name = info.Name, Hex = hex });
                    } finally { WlanFreeMemory(xml); }
                }
                return a.ToArray();
            } finally { WlanFreeMemory(p); }
        }

        public bool VerifyProfileEncrypted(Guid g, string profileName) {
            IntPtr xml = IntPtr.Zero; uint flags = 0, access;
            uint code = WlanGetProfile(handle, ref g, profileName, IntPtr.Zero, out xml, ref flags, out access);
            if (code != 0 || xml == IntPtr.Zero) return false;
            try {
                var doc = LoadSafeXml(xml);
                if (doc == null) return false;
                var node = doc.SelectSingleNode("/*[local-name()='WLANProfile']/*[local-name()='MSM']/*[local-name()='security']/*[local-name()='sharedKey']/*[local-name()='protected']");
                return node != null && string.Equals(node.InnerText, "true", StringComparison.OrdinalIgnoreCase);
            } finally { WlanFreeMemory(xml); }
        }

        static string BuildProfileXml(string escName, string ssidHexUpper, string connMode, string auth, string enc, string wpa3Ext, string keyBlock) {
            return
                "<?xml version=\"1.0\"?>" +
                "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">" +
                "<name>" + escName + "</name>" +
                "<SSIDConfig><SSID><hex>" + ssidHexUpper + "</hex><name>" + escName + "</name></SSID></SSIDConfig>" +
                "<connectionType>ESS</connectionType>" +
                "<connectionMode>" + connMode + "</connectionMode>" +
                "<MSM><security><authEncryption>" +
                "<authentication>" + auth + "</authentication>" +
                "<encryption>" + enc + "</encryption>" +
                "<useOneX>false</useOneX>" +
                wpa3Ext +
                "</authEncryption>" + keyBlock + "</security></MSM>" +
                "</WLANProfile>";
        }

        uint TrySetProfile(Guid g, string xml, bool overwrite, out uint reason) {
            // bOverwrite=false by default prevents silently overwriting an existing profile;
            // overwrite=true is used only when updating a stale saved password after PSK mismatch.
            uint code = WlanSetProfile(handle, ref g, 0, xml, null, overwrite, IntPtr.Zero, out reason);
            if (code == 5) {
                code = WlanSetProfile(handle, ref g, 2, xml, null, overwrite, IntPtr.Zero, out reason);
            }
            return code;
        }

        public string SaveProfile(Guid g, string ssidName, string ssidHex, uint authAlgo, uint cipherAlgo, SecureString password) {
            return SaveProfile(g, ssidName, ssidHex, authAlgo, cipherAlgo, password, false);
        }

        public string SaveProfile(Guid g, string ssidName, string ssidHex, uint authAlgo, uint cipherAlgo, SecureString password, bool overwrite) {
            if (string.IsNullOrEmpty(ssidName) || ssidName.Length > 64)
                throw new ArgumentException("Invalid SSID name length.");
            if (string.IsNullOrEmpty(ssidHex) || ssidHex.Length > 64 || (ssidHex.Length % 2) != 0)
                throw new ArgumentException("Invalid SSID hex.");
            for (int i = 0; i < ssidHex.Length; i++) {
                char ch = ssidHex[i];
                bool isHex = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F') || (ch >= 'a' && ch <= 'f');
                if (!isHex) throw new ArgumentException("Invalid SSID hex character.");
            }

            string auth = "WPA2PSK";
            string enc = "AES";
            bool isOpen = false;
            bool isOwe = (authAlgo == 10);
            bool isWpa3 = false;

            if (isOwe) {
                auth = "OWE";
                enc = "AES";
            } else if (password == null || password.Length == 0 || authAlgo == 1) {
                isOpen = true;
                auth = "open";
                enc = "none";
            } else {
                if (password.Length < 8 || password.Length > 63)
                    throw new ArgumentException("WPA/WPA2/WPA3 passphrases must be between 8 and 63 characters.");
                switch (authAlgo) {
                    case 9: auth = "WPA3SAE"; isWpa3 = true; break;
                    case 7: auth = "WPA2PSK"; break;
                    case 4: auth = "WPAPSK"; break;
                    default: auth = "WPA2PSK"; break;
                }
                switch (cipherAlgo) {
                    case 2: enc = "TKIP"; break;
                    case 4: enc = "AES"; break;
                    case 8: enc = isWpa3 ? "GCMP" : "AES"; break;
                    case 9: enc = isWpa3 ? "GCMP256" : "AES"; break;
                    default: enc = "AES"; break;
                }
            }

            string escName = SecurityElement.Escape(ssidName);
            string ssidHexUpper = ssidHex.ToUpperInvariant();
            string connMode = isOpen ? "manual" : "auto";
            IntPtr bstr = IntPtr.Zero;
            try {
                string keyBlock = "";
                if (!isOpen && !isOwe) {
                    bstr = Marshal.SecureStringToGlobalAllocUnicode(password);
                    string rawKey = Marshal.PtrToStringUni(bstr);
                    string escKey = SecurityElement.Escape(rawKey);
                    keyBlock = "<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>" + escKey + "</keyMaterial></sharedKey>";
                }

                string wpa3Ext = isWpa3
                    ? "<transitionMode xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v4\">true</transitionMode>"
                    : "";

                // Profile XML is passed strictly in-memory to WlanSetProfile.
                // Windows WLAN AutoConfig (wlansvc) immediately encrypts keyMaterial with DPAPI before storing it.
                string xml = BuildProfileXml(escName, ssidHexUpper, connMode, auth, enc, wpa3Ext, keyBlock);
                uint reason;
                uint code = TrySetProfile(g, xml, overwrite, out reason);
                if (code != 0 && isWpa3 && !isOpen) {
                    string fallbackXml = BuildProfileXml(escName, ssidHexUpper, connMode, "WPA2PSK", "AES", "", keyBlock);
                    code = TrySetProfile(g, fallbackXml, overwrite, out reason);
                }
                if (code != 0) {
                    throw new Win32Exception((int)code, "WlanSetProfile failed (code " + code + ", reason " + reason + ").");
                }
                return ssidName;
            } finally {
                if (bstr != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(bstr);
            }
        }

        public void Connect(Guid g, string profile, string bssid) {
            if (string.IsNullOrEmpty(bssid)) throw new ArgumentException("Invalid BSSID.");
            string[] parts = bssid.Split(':');
            if (parts.Length != 6) throw new ArgumentException("Invalid BSSID format.");
            IntPtr list = Marshal.AllocHGlobal(20);
            try {
                for (int i = 0; i < 20; i++) Marshal.WriteByte(list, i, 0);
                Marshal.WriteByte(list, 0, 0x80); Marshal.WriteByte(list, 1, 1); Marshal.WriteInt16(list, 2, 20);
                Marshal.WriteInt32(list, 4, 1); Marshal.WriteInt32(list, 8, 1);
                for (int i = 0; i < 6; i++) Marshal.WriteByte(list, 12 + i, Convert.ToByte(parts[i], 16));
                var p = new Parameters { Mode = 0, Profile = profile, Ssid = IntPtr.Zero, Bssids = list, BssType = 1, Flags = 0 };
                Check(WlanConnect(handle, ref g, ref p, IntPtr.Zero));
            } finally { Marshal.FreeHGlobal(list); }
        }

        public void ConnectProfile(Guid g, string profile) {
            var p = new Parameters { Mode = 0, Profile = profile, Ssid = IntPtr.Zero, Bssids = IntPtr.Zero, BssType = 1, Flags = 0 };
            Check(WlanConnect(handle, ref g, ref p, IntPtr.Zero));
        }

        public void Disconnect(Guid g) {
            WlanDisconnect(handle, ref g, IntPtr.Zero);
        }

        public Current Status(Guid g) {
            IntPtr p = IntPtr.Zero; uint size, type;
            uint code = WlanQueryInterface(handle, ref g, 7, IntPtr.Zero, out size, out p, out type);
            if (code == 5023) return new Current { State = 0 };
            Check(code);
            if (p == IntPtr.Zero) return new Current { State = 0 };
            try {
                if (size < (uint)Marshal.SizeOf(typeof(Connection))) return new Current { State = 0 };
                var c = (Connection)Marshal.PtrToStructure(p, typeof(Connection));
                return new Current {
                    State = c.State,
                    Profile = c.Profile,
                    Hex = Hex(c.Association.Ssid.Bytes, c.Association.Ssid.Length),
                    Bssid = BitConverter.ToString(c.Association.Mac).Replace("-", ":"),
                    Quality = c.Association.Quality,
                    Rx = c.Association.Rx,
                    Tx = c.Association.Tx,
                    PhyType = c.Association.PhyType
                };
            } finally { WlanFreeMemory(p); }
        }
    }
}
'@
}

function Format-SafeText([string]$Text) {
    if (-not $Text) { return '' }
    # Strip OSC, DCS/APC/PM/SOS, CSI (7-bit & 8-bit C1 0x9B), standalone 2-byte ESC, C0/C1 controls, and BiDi overrides.
    $clean = [regex]::Replace($Text, '\x1B\][^\x07\x1B]*(\x07|\x1B\\)', '')
    $clean = [regex]::Replace($clean, '\x1B[PX^_][^\x1B]*\x1B\\', '')
    $clean = [regex]::Replace($clean, '(\x1B\[|\x9B)[0-9;?]*[ -/]*[@-~]', '')
    $clean = [regex]::Replace($clean, '\x1B[@-~]', '')
    $clean = [regex]::Replace($clean, '[\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]', '')
    return [regex]::Replace($clean, '[\x00-\x1F\x7F-\x9F]', '?')
}

function Get-Band([uint32]$Frequency) {
    $ghz = $Frequency / 1000000.0
    if ($ghz -ge 2.4 -and $ghz -lt 2.5) { return '2.4 GHz' }
    if ($ghz -ge 4.9 -and $ghz -lt 5.925) { return '5 GHz' }
    if ($ghz -ge 5.925 -and $ghz -le 7.125) { return '6 GHz' }
    if ($ghz -ge 57 -and $ghz -le 71) { return '60 GHz' }
    return ('{0:0.###} GHz (frequency)' -f $ghz)
}

function Get-WifiChannel([uint32]$Frequency) {
    if ($Frequency -eq 0) { return $null }
    # Native wlanapi.dll reports frequency in kHz; accept MHz as well for helpers/tests.
    $mhz = if ($Frequency -ge 100000) { [int][math]::Round($Frequency / 1000.0) } else { [int]$Frequency }
    if ($mhz -eq 2484) { return 14 }
    if ($mhz -ge 2412 -and $mhz -le 2472 -and (($mhz - 2407) % 5) -eq 0) {
        return [int](($mhz - 2407) / 5)
    }
    if ($mhz -ge 5000 -and $mhz -lt 5925 -and (($mhz - 5000) % 5) -eq 0) {
        return [int](($mhz - 5000) / 5)
    }
    if ($mhz -ge 5955 -and $mhz -le 7115 -and (($mhz - 5950) % 5) -eq 0) {
        return [int](($mhz - 5950) / 5)
    }
    if ($mhz -eq 5935) { return 2 }
    if ($mhz -ge 58320 -and $mhz -le 69120 -and (($mhz - 56160) % 2160) -eq 0) {
        return [int](($mhz - 56160) / 2160)
    }
    return $null
}

function Get-PhyLabel([uint32]$PhyType, [string]$BandName = '') {
    switch ($PhyType) {
        4 { '802.11a' }
        5 { '802.11b' }
        6 { '802.11g' }
        7 { 'Wi-Fi 4' }
        8 { 'Wi-Fi 5' }
        9 { 'Wi-Fi 60G' }
        10 { if ($BandName -eq '6 GHz') { 'Wi-Fi 6E' } else { 'Wi-Fi 6' } }
        11 { 'Wi-Fi 7' }
        default { '' }
    }
}

function Get-BandPriority([string]$BandName) {
    switch ($BandName) {
        '6 GHz'   { 3 }
        '5 GHz'   { 2 }
        '2.4 GHz' { 1 }
        '60 GHz'  { 4 }
        default   { 0 }
    }
}

function Select-BestBandAp($AccessPoints, [int]$MinSignal = 55) {
    $list = @($AccessPoints)
    if (-not $list.Count) { return $null }
    $bestEligible = $null
    $bestEligibleScore = -1
    $bestFallback = $null
    $bestFallbackScore = -1
    foreach ($ap in $list) {
        $ghz = $ap.Frequency / 1000000.0
        $prio = if ($ghz -ge 57 -and $ghz -le 71) { 4 }
                elseif ($ghz -ge 5.925 -and $ghz -le 7.125) { 3 }
                elseif ($ghz -ge 4.9 -and $ghz -lt 5.925) { 2 }
                elseif ($ghz -ge 2.4 -and $ghz -lt 2.5) { 1 }
                else { 0 }
        $q = [int]$ap.Quality
        if ($q -ge $MinSignal) {
            $score = ($prio * 1000) + $q
            if ($score -gt $bestEligibleScore) {
                $bestEligibleScore = $score
                $bestEligible = $ap
            }
        } else {
            $fScore = ($q * 10) + $prio
            if ($fScore -gt $bestFallbackScore) {
                $bestFallbackScore = $fScore
                $bestFallback = $ap
            }
        }
    }
    if ($null -ne $bestEligible) { return $bestEligible }
    return $bestFallback
}

function Resolve-BandName([string]$InputBand) {
    if (-not $InputBand) { return '' }
    $b = $InputBand.Trim()
    if ($b -match '(?i)^2[.,]?4(\s*ghz)?$') { return '2.4 GHz' }
    if ($b -match '(?i)^5(\s*ghz)?$') { return '5 GHz' }
    if ($b -match '(?i)^6(\s*ghz)?$') { return '6 GHz' }
    if ($b -match '(?i)^60(\s*ghz)?$') { return '60 GHz' }
    return $b
}

function Get-AuthLabel([uint32]$Auth, [bool]$Secured) {
    if (-not $Secured) { return 'Open' }
    switch ($Auth) {
        1 { 'Open' }
        2 { 'Shared/WEP' }
        3 { 'WPA-Enterprise' }
        4 { 'WPA-Personal' }
        6 { 'WPA2-Enterprise' }
        7 { 'WPA2-Personal' }
        8 { 'WPA3-Enterprise' }
        9 { 'WPA3-Personal' }
        10 { 'OWE' }
        11 { 'WPA3-Enterprise' }
        default { 'Secured' }
    }
}

function Select-Item($Items, [string]$Prompt, [scriptblock]$Label) {
    $Items = @($Items)
    if (-not $Items.Count) { throw 'No options available.' }
    if ($Items.Count -eq 1) { Write-Host (& $Label $Items[0]); return $Items[0] }
    for ($i = 0; $i -lt $Items.Count; $i++) { Write-Host ('{0,3}. {1}' -f ($i + 1), (& $Label $Items[$i])) }
    while ($true) {
        $raw = Read-Host "$Prompt (1-$($Items.Count), Q to quit)"
        if ($null -eq $raw) { throw [OperationCanceledException]::new('Cancelled.') }
        $answer = $raw.Trim()
        if ($answer -eq 'q') { throw [OperationCanceledException]::new('Cancelled.') }
        $number = 0
        if ([int]::TryParse($answer, [ref]$number) -and $number -ge 1 -and $number -le $Items.Count) { return $Items[$number - 1] }
    }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = [Security.Principal.WindowsPrincipal]::new($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin([bool]$IsAdmin, [string]$CurrentUser, [string]$Action) {
    if (-not $IsAdmin) {
        throw "Access denied: '$Action' requires an elevated Administrator terminal. Current role: Standard User ($CurrentUser)."
    }
}

function Get-CurrentUserName {
    return [Security.Principal.WindowsIdentity]::GetCurrent().Name
}

function Get-WlanFailureHint([datetime]$Since, [string]$TargetSsid) {
    if (-not $TargetSsid) { return $null }
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
            Id        = @(8002, 11004)
            StartTime = $Since.AddSeconds(-1)
        } -MaxEvents 12 -ErrorAction SilentlyContinue)
        foreach ($ev in $events) {
            $msg = [string]$ev.Message
            if ($msg.IndexOf($TargetSsid, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            if ($msg -match '(?i)PSK mismatch|security key|passphrase|authentication.*fail|key.*incorrect') {
                return 'PSK_MISMATCH'
            }
            if ($msg -match 'Failure Reason:\s*(.+)') {
                return $Matches[1].Trim()
            }
        }
    } catch {}
    return $null
}

function Wait-WlanIdleOrConnected($NativeObj, [guid]$IfaceId, [int]$TimeoutSeconds = 10) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $st = $NativeObj.Status($IfaceId)
            # States 0 (not_ready/disconnected-4) or 1 (connected): wait out transient associating/authenticating states (2,3,5,6,7)
            if ($st.State -in @(0, 1, 4)) { return }
        } catch { return }
        Start-Sleep -Milliseconds 500
    }
}

function Ensure-TargetInScanCache($NativeObj, [guid]$IfaceId, [string]$TargetHex, [int]$MaxAttempts = 3) {
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            $avail = @($NativeObj.AvailableNetworks($IfaceId))
            if ($avail | Where-Object { $_.Hex -eq $TargetHex }) { return $true }
        } catch {}
        Wait-WlanIdleOrConnected $NativeObj $IfaceId 8
        try { $NativeObj.Scan($IfaceId) } catch {}
        for ($w = 0; $w -lt 8; $w++) {
            Start-Sleep -Milliseconds 500
            try {
                $avail = @($NativeObj.AvailableNetworks($IfaceId))
                if ($avail | Where-Object { $_.Hex -eq $TargetHex }) { return $true }
            } catch {}
        }
    }
    return $false
}

function Wait-AdapterReady($AdapterName, [int]$TimeoutSeconds = 20) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $nic = Get-NetAdapter -Name $AdapterName -ErrorAction SilentlyContinue
        if ($nic -and $nic.AdminStatus -eq 'Up' -and $nic.Status -ne 'Not Present') {
            Start-Sleep -Seconds 3
            return
        }
        Start-Sleep -Seconds 1
    }
}

function Ensure-WindowsPrerequisites {
    $isAdmin = Test-Admin

    # 1. Clear Mark-of-the-Web strictly for this script file only.
    if ($PSCommandPath) {
        Unblock-File -LiteralPath $PSCommandPath -ErrorAction SilentlyContinue
    }

    # 2. Ensure WLAN AutoConfig service (WlanSvc) is running.
    $wlanSvc = Get-Service -Name 'WlanSvc' -ErrorAction SilentlyContinue
    if (-not $wlanSvc) {
        throw 'Windows WLAN AutoConfig service (WlanSvc) is not installed on this PC. Install the Wireless LAN Service feature first.'
    }
    if ($wlanSvc.Status -ne 'Running') {
        if ($isAdmin) {
            Write-Host 'Starting Windows WLAN AutoConfig service (WlanSvc)...' -ForegroundColor Yellow
            if ($wlanSvc.StartType -eq 'Disabled') {
                Set-Service -Name 'WlanSvc' -StartupType Automatic
            }
            Start-Service -Name 'WlanSvc'
            $wlanSvc.WaitForStatus('Running', [TimeSpan]::FromSeconds(15))
            Write-Host 'WLAN AutoConfig service started.' -ForegroundColor Green
        } else {
            throw 'Windows WLAN AutoConfig service (WlanSvc) is stopped. An Administrator must start it from an elevated terminal.'
        }
    }

    # 3. Ensure Location permissions are enabled (required on Windows 11 24H2+ for Wi-Fi scanning).
    $hkcuLoc = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    $hkcuNonPkg = "$hkcuLoc\NonPackaged"
    $hklmLoc = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'

    foreach ($regPath in @($hkcuLoc, $hkcuNonPkg)) {
        try {
            if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
            $cur = (Get-ItemProperty -Path $regPath -Name 'Value' -ErrorAction SilentlyContinue).Value
            if ($cur -ne 'Allow') {
                Set-ItemProperty -Path $regPath -Name 'Value' -Value 'Allow' -Type String
                Write-Host "Enabled user Location permission for Wi-Fi scanning ($regPath)." -ForegroundColor Yellow
            }
        } catch {
            Write-Warning "Could not update user Location setting ($regPath): $($_.Exception.Message)"
        }
    }

    $hklmVal = (Get-ItemProperty -Path $hklmLoc -Name 'Value' -ErrorAction SilentlyContinue).Value
    if ($hklmVal -and $hklmVal -ne 'Allow') {
        if ($isAdmin) {
            try {
                Set-ItemProperty -Path $hklmLoc -Name 'Value' -Value 'Allow' -Type String
                Write-Host 'Enabled system-wide Location permission for Wi-Fi scanning.' -ForegroundColor Yellow
            } catch {
                Write-Warning "Could not enable system-wide Location permission: $($_.Exception.Message)"
            }
        } else {
            Write-Warning 'System-wide Location access is disabled. If Wi-Fi scanning fails, enable Location in Windows Settings.'
        }
    }

    $lfsvc = Get-Service -Name 'lfsvc' -ErrorAction SilentlyContinue
    if ($lfsvc -and $lfsvc.Status -ne 'Running' -and $isAdmin) {
        try {
            if ($lfsvc.StartType -eq 'Disabled') { Set-Service -Name 'lfsvc' -StartupType Manual }
            Start-Service -Name 'lfsvc' -ErrorAction SilentlyContinue
        } catch {}
    }

    # 4. Re-enable disabled Wi-Fi adapter ONLY when running in an elevated Admin terminal
    # (avoids auto-loading heavy CIM/WMI NetAdapter modules for standard-user commands).
    if ($isAdmin -and (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue)) {
        $wifiNics = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -like '*Wi-Fi*' -or $_.InterfaceDescription -match '(?i)wi-?fi|wireless|802\.11|wlan'
        })
        foreach ($nic in $wifiNics) {
            if ($nic.Status -eq 'Disabled' -or $nic.AdminStatus -ne 'Up') {
                Write-Host "Enabling disabled Wi-Fi adapter '$($nic.Name)'..." -ForegroundColor Yellow
                Enable-NetAdapter -Name $nic.Name -Confirm:$false -ErrorAction SilentlyContinue
                Wait-AdapterReady $nic.Name
            }
        }
    }
}

function Set-DriverValue($Adapter, $Property, [string[]]$Value) {
    Set-NetAdapterAdvancedProperty -Name $Adapter.Name -RegistryKeyword $Property.RegistryKeyword -RegistryValue $Value -NoRestart
}

function Get-ModeBand($Property) {
    $text = $Property.DisplayName + ' ' + $Property.RegistryKeyword
    if ($text -match '(?i)(2[._]?4\s*G|2g\b)') { return '2.4 GHz' }
    if ($text -match '(?i)(6\s*G|6g\b)') { return '6 GHz' }
    if ($text -match '(?i)(5\s*G|5g\b)') { return '5 GHz' }
    return $null
}

function Find-CombinedWirelessModeValue($Properties, [string]$BandName) {
    $combined = $Properties | Where-Object {
        -not (Get-ModeBand $_) -and
        ($_.DisplayName -match '(?i)wireless\s*mode|802\.11a/b/g' -or $_.RegistryKeyword -match '(?i)^WirelessMode$') -and
        $_.ValidDisplayValues.Count -ge 2
    } | Select-Object -First 1
    if (-not $combined) { return $null }

    for ($i = 0; $i -lt $combined.ValidDisplayValues.Count; $i++) {
        $val = [string]$combined.ValidDisplayValues[$i]
        if ($val -match '(?i)dual|auto|a/b/g|b/g/a|2\.4.*5|5.*2\.4') { continue }
        $matched = switch ($BandName) {
            '5 GHz' { ($val -match '(?i)(5\s*G|802\.11a\b)') -and ($val -notmatch '(?i)(2[.,]?4|802\.11b|802\.11g|6\s*G)') }
            '2.4 GHz' { ($val -match '(?i)(2[.,]?4\s*G|802\.11b/g|802\.11g)') -and ($val -notmatch '(?i)(5\s*G|802\.11a|6\s*G)') }
            '6 GHz' { ($val -match '(?i)(6\s*G)') -and ($val -notmatch '(?i)(2[.,]?4|5\s*G)') }
            default { $false }
        }
        if ($matched) {
            return [pscustomobject]@{ Property = $combined; Value = @([string]$combined.ValidRegistryValues[$i]); Display = $val }
        }
    }
    return $null
}

function Get-DisabledPropertyIndex($Property) {
    for ($i = 0; $i -lt $Property.ValidDisplayValues.Count; $i++) {
        $dv = [string]$Property.ValidDisplayValues[$i]
        if ($dv -match '(?i)^(disabled|off|disable|d[e\u00e9]sactiv[e\u00e9]|deaktiviert|deshabilitado|desativado|disabilitato|\u0432\u044b\u043a\u043b|\u7121\u52b9|\u5df2\u7981\u7528)$') {
            return $i
        }
    }
    if ($Property.ValidRegistryValues) {
        $idx0 = [array]::IndexOf([string[]]$Property.ValidRegistryValues, '0')
        if ($idx0 -ge 0) { return $idx0 }
    }
    return -1
}

function Get-DefaultPropertyValue($Property) {
    if ($Property.DefaultDisplayValue) {
        $idx = [array]::IndexOf([string[]]$Property.ValidDisplayValues, [string]$Property.DefaultDisplayValue)
        if ($idx -ge 0) {
            return [pscustomobject]@{ Value = @([string]$Property.ValidRegistryValues[$idx]); Display = [string]$Property.DefaultDisplayValue }
        }
    }
    if ($null -ne $Property.DefaultRegistryValue -and ([string]$Property.DefaultRegistryValue) -ne '') {
        $regVal = [string]$Property.DefaultRegistryValue
        $idx = [array]::IndexOf([string[]]$Property.ValidRegistryValues, $regVal)
        $disp = if ($idx -ge 0 -and $Property.ValidDisplayValues) { [string]$Property.ValidDisplayValues[$idx] } else { $regVal }
        return [pscustomobject]@{ Value = @($regVal); Display = $disp }
    }
    return $null
}

function Get-DefaultEnabledValue($Property) {
    $def = Get-DefaultPropertyValue $Property
    if ($def -and $def.Value[0] -ne '0') {
        return $def.Value
    }
    return $null
}

function Test-AllowedBackupProperty($Property) {
    if (-not $Property) { return $false }
    return [bool](
        (Get-ModeBand $Property) -or
        ($Property.DisplayName -match '(?i)preferred.*band|band.*prefer|roam|wireless\s*mode') -or
        ($Property.RegistryKeyword -match '(?i)prefer.*band|roam|wirelessmode')
    )
}

function Get-RoamingProperty($Properties) {
    return (@($Properties) | Where-Object {
        ($_.DisplayName -match '(?i)roam' -or $_.RegistryKeyword -match '(?i)roam') -and
        $_.ValidDisplayValues -and $_.ValidDisplayValues.Count -ge 2
    } | Select-Object -First 1)
}

function Resolve-RoamingTarget($Property, [string]$Level) {
    if (-not $Property -or -not $Level) { return $null }
    $lvl = $Level.Trim().ToLowerInvariant()
    if ($lvl -eq 'default') {
        return (Get-DefaultPropertyValue $Property)
    }
    $vals = @($Property.ValidDisplayValues)
    $regs = @($Property.ValidRegistryValues)
    if ($vals.Count -eq 0 -or $regs.Count -ne $vals.Count) { return $null }

    $pattern = switch ($lvl) {
        'lowest'  { '(?i)\blowest\b|\bdisabled\b|\bmin(imum)?\b' }
        'low'     { '(?i)\bmedium[- ]?low\b|\blow\b' }
        'medium'  { '(?i)\bmedium\b(?!.*(low|high))|\bnormal\b|\bmoderate\b' }
        'high'    { '(?i)\bmedium[- ]?high\b|\bhigh\b(?!est)' }
        'highest' { '(?i)\bhighest\b|\bmax(imum)?\b|\baggressive\b' }
        default   { $null }
    }
    if ($pattern) {
        for ($i = 0; $i -lt $vals.Count; $i++) {
            if ([string]$vals[$i] -match $pattern) {
                return [pscustomobject]@{ Value = @([string]$regs[$i]); Display = [string]$vals[$i] }
            }
        }
    }
    # Positional fallback across ordered levels (e.g. 5-level or 6-level drivers)
    $last = $vals.Count - 1
    $idx = switch ($lvl) {
        'lowest'  { 0 }
        'low'     { [int][math]::Floor($last * 0.25) }
        'medium'  { [int][math]::Round($last * 0.5) }
        'high'    { [int][math]::Ceiling($last * 0.75) }
        'highest' { $last }
        default   { -1 }
    }
    if ($idx -ge 0 -and $idx -le $last) {
        return [pscustomobject]@{ Value = @([string]$regs[$idx]); Display = [string]$vals[$idx] }
    }
    return $null
}

function Get-AppDataDir {
    $baseAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { $env:TEMP }
    return (Join-Path $baseAppData 'WifiBandPicker')
}

function Get-PresetsPath {
    return (Join-Path (Get-AppDataDir) 'presets.json')
}

function Assert-NotReparsePoint([string]$Path) {
    if (-not $Path) { return }
    $dir = Split-Path -Parent $Path
    if ($dir -and (Test-Path -LiteralPath $dir)) {
        $dirItem = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
        if ($dirItem -and ($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw "Security check failed: Directory '$dir' is a symlink or junction reparse point."
        }
    }
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw "Security check failed: File '$Path' is a symlink or reparse point."
        }
    }
}

function Read-BoundedText([string]$Path, [int]$MaxBytes = 1048576) {
    Assert-NotReparsePoint $Path
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer) {
        throw "Expected a regular file at '$Path', found a directory."
    }
    if ($item.Length -gt $MaxBytes) {
        throw "File '$Path' ($($item.Length) bytes) exceeds the $MaxBytes-byte memory safety limit."
    }
    return [System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::UTF8)
}

function Read-Presets([string]$Path = '') {
    if (-not $Path) { $Path = Get-PresetsPath }
    $result = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $result }
    Assert-NotReparsePoint $Path
    try {
        $raw = Read-BoundedText $Path $script:MaxStateFileBytes
        if (-not $raw -or -not $raw.Trim()) { return $result }
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        if ($parsed -and $parsed.presets) {
            foreach ($prop in $parsed.presets.PSObject.Properties) {
                if ($result.Count -ge $script:MaxPresetEntries) {
                    Write-Warning "Presets file exceeds $($script:MaxPresetEntries) entries; truncating excess entries."
                    break
                }
                $ssidKey = [string]$prop.Name
                if (-not $ssidKey -or $ssidKey.Length -gt 64) { continue }
                $entry = $prop.Value
                if ($entry -and $entry.band) {
                    $normB = Resolve-BandName (Format-SafeText ([string]$entry.band))
                    if ($normB -notin @('2.4 GHz', '5 GHz', '6 GHz', '60 GHz')) { continue }
                    $m = if ($entry.mode -in @('BssidOnly', 'PreferBand', 'BandOnly')) { [string]$entry.mode } else { 'BssidOnly' }
                    $result[$ssidKey] = [pscustomobject]@{
                        Ssid    = $ssidKey
                        Band    = $normB
                        Mode    = $m
                        Updated = if ($entry.updated) { Format-SafeText ([string]$entry.updated) } else { '' }
                    }
                }
            }
        }
    } catch {
        Write-Warning "Presets file '$Path' is unreadable, oversized, or corrupted; ignoring it."
    }
    return $result
}

function Write-AtomicJson([string]$Path, [string]$JsonText) {
    if ($JsonText.Length -gt $script:MaxStateFileBytes) {
        throw "Refusing to write state file exceeding $($script:MaxStateFileBytes) bytes."
    }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    Assert-NotReparsePoint $Path
    $tmp = Join-Path $dir ('.' + (Split-Path -Leaf $Path) + '.tmp.' + $PID)
    try {
        [System.IO.File]::WriteAllText($tmp, $JsonText, [System.Text.UTF8Encoding]::new($false))
        Assert-NotReparsePoint $Path
        Move-Item -LiteralPath $tmp -Destination $Path -Force
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Write-Presets([hashtable]$Presets, [string]$Path = '') {
    if (-not $Path) { $Path = Get-PresetsPath }
    if ($Presets.Count -gt $script:MaxPresetEntries) {
        throw "Preset count ($($Presets.Count)) exceeds maximum limit of $($script:MaxPresetEntries)."
    }
    $ordered = [ordered]@{}
    foreach ($k in ($Presets.Keys | Sort-Object)) {
        if (([string]$k).Length -gt 64) {
            throw "SSID length exceeds 64-character safety limit."
        }
        $e = $Presets[$k]
        $ordered[$k] = [ordered]@{
            band    = [string]$e.Band
            mode    = [string]$e.Mode
            updated = if ($e.Updated) { [string]$e.Updated } else { (Get-Date).ToString('o') }
        }
    }
    $jsonText = ([pscustomobject]@{ version = 1; presets = $ordered } | ConvertTo-Json -Depth 6)
    Write-AtomicJson $Path $jsonText
}

function Save-AdapterBackup([string]$BackupFile, $Changes) {
    $dir = Split-Path -Parent $BackupFile
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    Assert-NotReparsePoint $BackupFile
    $snapshot = @($Changes | ForEach-Object { [pscustomobject]@{ RegistryKeyword = $_.Property.RegistryKeyword; RegistryValue = @($_.Property.RegistryValue) } })
    if (-not (Test-Path -LiteralPath $BackupFile)) {
        Write-AtomicJson $BackupFile ([pscustomobject]@{ Properties = $snapshot } | ConvertTo-Json -Depth 6)
    } else {
        $merged = @()
        try {
            $old = (Read-BoundedText $BackupFile $script:MaxStateFileBytes) | ConvertFrom-Json -ErrorAction Stop
            if ($old -and $old.Properties) {
                $merged = @($old.Properties | Where-Object { $_ -and $_.RegistryKeyword } | Select-Object -First 128)
            }
        } catch {
            Write-Warning "Existing backup file '$BackupFile' was corrupted or oversized; replacing with fresh baseline snapshot."
        }
        foreach ($p in $snapshot) { if ($merged.RegistryKeyword -notcontains $p.RegistryKeyword) { $merged += $p } }
        Write-AtomicJson $BackupFile ([pscustomobject]@{ Properties = $merged } | ConvertTo-Json -Depth 6)
    }
    return $snapshot
}

if ($LibraryMode) {
    return
}

function Write-Ui([string]$Message, [string]$Color = '') {
    if ($Json) { return }
    if ($Color) { Write-Host $Message -ForegroundColor $Color } else { Write-Host $Message }
}

$native = $null
try {
    $isAdmin = Test-Admin
    $currentUser = Get-CurrentUserName
    if ($isAdmin) {
        Write-Ui "User: $currentUser | Role: Administrator (elevated terminal - full access)" 'Cyan'
    } else {
        Write-Ui "User: $currentUser | Role: Standard User (non-elevated terminal - admin commands disabled)" 'DarkYellow'
    }

    # Strict RBAC: Admin commands may ONLY run when the current terminal is already elevated as Administrator.
    if ($Restore) { Assert-Admin $isAdmin $currentUser '-Restore' }
    if ($ResetDefaults) { Assert-Admin $isAdmin $currentUser '-ResetDefaults' }
    if ($Roaming) { Assert-Admin $isAdmin $currentUser "-Roaming $Roaming" }
    if ($Mode -in @('PreferBand', 'BandOnly')) { Assert-Admin $isAdmin $currentUser "-Mode $Mode" }

    # Fast-path preset management commands (no Wi-Fi hardware required).
    $presetsFile = Get-PresetsPath
    if ($ListPresets) {
        $presets = Read-Presets $presetsFile
        if ($Json) {
            $arr = @($presets.Values | Sort-Object Ssid | ForEach-Object {
                [pscustomobject]@{ ssid = $_.Ssid; band = $_.Band; mode = $_.Mode; updated = $_.Updated }
            })
            [pscustomobject]@{ presets_file = $presetsFile; count = $arr.Count; presets = $arr } | ConvertTo-Json -Depth 6
        } elseif ($presets.Count -eq 0) {
            Write-Host "No saved SSID band presets found ($presetsFile)."
        } else {
            Write-Host "Saved SSID band presets ($presetsFile):" -ForegroundColor Cyan
            foreach ($k in ($presets.Keys | Sort-Object)) {
                $p = $presets[$k]
                Write-Host ("  {0} -> {1} ({2})" -f (Format-SafeText $p.Ssid), $p.Band, $p.Mode)
            }
        }
        return
    }

    if ($DeletePreset) {
        $presets = Read-Presets $presetsFile
        if (-not $presets.ContainsKey($DeletePreset)) {
            throw "Preset for SSID '$(Format-SafeText $DeletePreset)' not found."
        }
        $presets.Remove($DeletePreset)
        Write-Presets $presets $presetsFile
        Write-Host "Deleted preset for '$(Format-SafeText $DeletePreset)'." -ForegroundColor Green
        return
    }

    if ($SavePreset -and $Ssid -and $Band -and -not $AutoBest -and -not $ApplyPresets) {
        $normBand = Resolve-BandName $Band
        if ($normBand -notin @('2.4 GHz', '5 GHz', '6 GHz', '60 GHz')) {
            throw "Invalid band '$(Format-SafeText $Band)'. Expected '2.4 GHz', '5 GHz', '6 GHz', or '60 GHz'."
        }
        $presetMode = if ($Mode) { $Mode } else { 'BssidOnly' }
        $presets = Read-Presets $presetsFile
        $presets[$Ssid] = [pscustomobject]@{ Ssid = $Ssid; Band = $normBand; Mode = $presetMode; Updated = (Get-Date).ToString('o') }
        Write-Presets $presets $presetsFile
        Write-Host "Saved preset: '$(Format-SafeText $Ssid)' -> $normBand ($presetMode)" -ForegroundColor Green
        return
    }

    # Doctor runs read-only diagnostics without modifying system state.
    if ($Doctor) {
        $checks = @()
        $wlanSvc = Get-Service -Name 'WlanSvc' -ErrorAction SilentlyContinue
        $checks += [pscustomobject]@{
            name   = 'WlanSvc'
            status = if ($wlanSvc -and $wlanSvc.Status -eq 'Running') { 'ok' } else { 'fail' }
            detail = if ($wlanSvc) { "Status=$($wlanSvc.Status), StartType=$($wlanSvc.StartType)" } else { 'Not installed' }
        }
        $hkcuLoc = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -Name 'Value' -ErrorAction SilentlyContinue).Value
        $hklmLoc = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -Name 'Value' -ErrorAction SilentlyContinue).Value
        $locOk = ($hkcuLoc -eq 'Allow') -and (-not $hklmLoc -or $hklmLoc -eq 'Allow')
        $checks += [pscustomobject]@{
            name   = 'LocationPermission'
            status = if ($locOk) { 'ok' } else { 'warn' }
            detail = "User=$hkcuLoc, System=$hklmLoc"
        }
        $nativeDoc = $null
        $ifaceList = @()
        try {
            Initialize-NativeWlan
            $nativeDoc = [WifiPicker.NativeV9]::new()
            $ifaceList = @($nativeDoc.Interfaces())
            $checks += [pscustomobject]@{
                name   = 'WlanAdapters'
                status = if ($ifaceList.Count -gt 0) { 'ok' } else { 'fail' }
                detail = if ($ifaceList.Count -gt 0) { ($ifaceList.Description -join '; ') } else { 'No active Wi-Fi interfaces' }
            }
        } catch {
            $checks += [pscustomobject]@{ name = 'WlanAdapters'; status = 'fail'; detail = $_.Exception.Message }
        } finally {
            if ($nativeDoc) { $nativeDoc.Dispose() }
        }

        if ($ifaceList.Count -gt 0 -and (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue)) {
            $nic = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [guid]$_.InterfaceGuid -eq $ifaceList[0].Id } | Select-Object -First 1
            if ($nic) {
                $props = @(Get-NetAdapterAdvancedProperty -Name $nic.Name -ErrorAction SilentlyContinue)
                $disabledBands = @()
                foreach ($p in $props) {
                    $mb = Get-ModeBand $p
                    if ($mb) {
                        $disIdx = Get-DisabledPropertyIndex $p
                        if ($disIdx -ge 0 -and ([string]$p.RegistryValue -eq [string]$p.ValidRegistryValues[$disIdx])) {
                            $disabledBands += $p.DisplayName
                        }
                    }
                }
                $checks += [pscustomobject]@{
                    name   = 'EnabledBands'
                    status = if ($disabledBands.Count -eq 0) { 'ok' } else { 'warn' }
                    detail = if ($disabledBands.Count -eq 0) { 'All driver frequency bands enabled' } else { "Disabled: $($disabledBands -join ', ')" }
                }
                $roamProp = Get-RoamingProperty $props
                if ($roamProp) {
                    $roamStatus = if ($roamProp.DisplayValue -match '(?i)highest') { 'warn' } else { 'ok' }
                    $checks += [pscustomobject]@{ name = 'RoamingAggressiveness'; status = $roamStatus; detail = "$($roamProp.DisplayName)=$($roamProp.DisplayValue)" }
                }
                $prefProp = $props | Where-Object { $_.DisplayName -match '(?i)preferred.*band|band.*prefer' -or $_.RegistryKeyword -match '(?i)prefer.*band' } | Select-Object -First 1
                $checks += [pscustomobject]@{
                    name   = 'DriverBandControls'
                    status = if ($prefProp -or $props.Count -gt 0) { 'ok' } else { 'warn' }
                    detail = if ($prefProp) { "PreferredBand=$($prefProp.DisplayValue)" } else { 'Session BssidOnly supported (no PreferredBand driver property)' }
                }
            }
        }
        $backupDir = Get-AppDataDir
        $checks += [pscustomobject]@{
            name   = 'PresetsStore'
            status = 'ok'
            detail = if (Test-Path -LiteralPath $presetsFile) { "Present ($((Read-Presets $presetsFile).Count) preset(s))" } else { 'No presets saved yet' }
        }
        $overall = if ($checks | Where-Object { $_.status -eq 'fail' }) { 'fail' } elseif ($checks | Where-Object { $_.status -eq 'warn' }) { 'warn' } else { 'ok' }
        if ($Json) {
            [pscustomobject]@{ os = 'windows'; user = $currentUser; is_admin = $isAdmin; status = $overall; checks = $checks; app_data = $backupDir } | ConvertTo-Json -Depth 6
        } else {
            Write-Host "Wi-Fi Band Picker Doctor (overall: $($overall.ToUpperInvariant()))" -ForegroundColor Cyan
            foreach ($c in $checks) {
                $col = switch ($c.status) { 'ok' { 'Green' } 'warn' { 'Yellow' } default { 'Red' } }
                Write-Host ("  [{0}] {1}: {2}" -f $c.status.ToUpperInvariant().PadRight(4), $c.name, $c.detail) -ForegroundColor $col
            }
        }
        return
    }

    Ensure-WindowsPrerequisites
    Initialize-NativeWlan
    $native = [WifiPicker.NativeV9]::new()
    $interfaces = @($native.Interfaces())
    if (-not $interfaces.Count) {
        throw 'No active Wi-Fi adapter found. Make sure Wi-Fi is turned on (hardware switch / Airplane mode off) and a Wi-Fi driver is installed.'
    }
    $iface = if ($Json -and $interfaces.Count -ge 1) { $interfaces[0] } else { Select-Item $interfaces 'Select adapter' { param($v) $v.Description } }
    # Only load heavy CIM/WMI NetAdapter modules when driver properties are actually needed.
    $needsNetAdapter = (-not $Watch) -and (-not ($ScanOnly -and $Json))
    $hasNetAdapter = $needsNetAdapter -and [bool](Get-Command Get-NetAdapter -ErrorAction SilentlyContinue)
    $adapter = if ($hasNetAdapter) {
        Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [guid]$_.InterfaceGuid -eq $iface.Id } | Select-Object -First 1
    } else { $null }

    $backupFolder = Get-AppDataDir
    $backupFile = Join-Path $backupFolder ($iface.Id.ToString() + '.json')

    if ($Restore) {
        if (-not $adapter) { throw 'Cannot match WLAN interface to a Windows network adapter for driver restore.' }
        if (-not (Test-Path -LiteralPath $backupFile)) { throw 'No saved driver settings for this adapter. Use -ResetDefaults to restore driver defaults.' }
        Assert-NotReparsePoint $backupFile
        try {
            $backup = (Read-BoundedText $backupFile $script:MaxStateFileBytes) | ConvertFrom-Json -ErrorAction Stop
        } catch {
            throw "Backup file '$backupFile' is corrupted, oversized, or invalid JSON. Use -ResetDefaults to restore driver defaults."
        }
        $liveProps = @(Get-NetAdapterAdvancedProperty -Name $adapter.Name)
        $restoredCount = 0
        foreach ($p in @($backup.Properties | Where-Object { $_ -and $_.RegistryKeyword })) {
            $live = $liveProps | Where-Object { $_.RegistryKeyword -eq $p.RegistryKeyword } | Select-Object -First 1
            if (-not $live) { continue }
            if (-not (Test-AllowedBackupProperty $live)) {
                Write-Warning "Skipping unexpected backup property '$($p.RegistryKeyword)'."
                continue
            }
            $vals = @($p.RegistryValue | ForEach-Object { [string]$_ })
            $allValid = ($vals.Count -gt 0) -and ($null -eq ($vals | Where-Object { $live.ValidRegistryValues -notcontains $_ }))
            if (-not $allValid) {
                Write-Warning "Skipping invalid backup value for '$($live.DisplayName)'."
                continue
            }
            Set-DriverValue $adapter $live $vals
            $restoredCount++
        }
        if ($restoredCount -gt 0) {
            Restart-NetAdapter -Name $adapter.Name -Confirm:$false
            Wait-AdapterReady $adapter.Name
            Write-Host 'Original adapter settings restored. Windows will reconnect normally.' -ForegroundColor Green
        } else {
            Write-Warning 'No valid backed-up band settings were found to restore.'
        }
        return
    }

    if ($ResetDefaults) {
        if (-not $adapter) { throw 'Cannot match WLAN interface to a Windows network adapter for driver reset.' }
        $allProps = @(Get-NetAdapterAdvancedProperty -Name $adapter.Name)
        $targets = @($allProps | Where-Object { Test-AllowedBackupProperty $_ })
        $resetCount = 0
        foreach ($p in $targets) {
            $def = Get-DefaultPropertyValue $p
            if (-not $def) { continue }
            if (([string]$p.RegistryValue) -eq $def.Value[0]) { continue }
            Set-DriverValue $adapter $p $def.Value
            Write-Host "  Reset $($p.DisplayName): '$($p.DisplayValue)' -> '$($def.Display)'"
            $resetCount++
        }
        if ($resetCount -gt 0) {
            Restart-NetAdapter -Name $adapter.Name -Confirm:$false
            Wait-AdapterReady $adapter.Name
            Write-Host 'Adapter band and roaming settings reset to driver defaults.' -ForegroundColor Green
        } else {
            Write-Host 'Adapter band and roaming settings are already at driver defaults.'
        }
        return
    }

    # Query adapter advanced properties once and reuse throughout the run.
    $properties = if ($adapter -and (Get-Command Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue)) {
        @(Get-NetAdapterAdvancedProperty -Name $adapter.Name -ErrorAction SilentlyContinue)
    } else { @() }

    if ($Roaming) {
        if (-not $adapter) { throw 'Cannot match WLAN interface to a Windows network adapter for roaming configuration.' }
        $roamProp = Get-RoamingProperty $properties
        if (-not $roamProp) { throw 'This Wi-Fi adapter does not expose a Roaming Aggressiveness driver property.' }
        $targetRoam = Resolve-RoamingTarget $roamProp $Roaming
        if (-not $targetRoam) { throw "Could not map roaming level '$Roaming' to a valid driver value for '$($roamProp.DisplayName)'." }
        $changes = @([pscustomobject]@{ Property = $roamProp; Value = $targetRoam.Value })
        $snapshot = Save-AdapterBackup $backupFile $changes
        Write-Host "Setting $($roamProp.DisplayName): '$($roamProp.DisplayValue)' -> '$($targetRoam.Display)'..." -ForegroundColor Yellow
        try {
            Set-DriverValue $adapter $roamProp $targetRoam.Value
            Restart-NetAdapter -Name $adapter.Name -Confirm:$false
            Wait-AdapterReady $adapter.Name
            Write-Host "Updated $($roamProp.DisplayName) to '$($targetRoam.Display)' (original backed up; use -Restore to revert)." -ForegroundColor Green
        } catch {
            foreach ($p in $snapshot) { try { Set-DriverValue $adapter $p @($p.RegistryValue) } catch {} }
            try { Restart-NetAdapter -Name $adapter.Name -Confirm:$false; Wait-AdapterReady $adapter.Name } catch {}
            throw
        }
        return
    }

    if ($Status -or $Watch) {
        $script:cachedWatchAp = $null
        $getLiveStatus = {
            $st = $native.Status($iface.Id)
            $connected = ($st.State -eq 1)
            if (-not $connected) {
                $script:cachedWatchAp = $null
                return [pscustomobject]@{
                    connected = $false; adapter = $iface.Description; ssid = ''; band = ''; channel = $null; phy = ''
                    bssid = ''; freq_mhz = 0; rssi_dbm = $null; signal = 0; rx_mbps = 0; tx_mbps = 0
                }
            }
            $ap = if ($script:cachedWatchAp -and $script:cachedWatchAp.Bssid -eq $st.Bssid) {
                $script:cachedWatchAp
            } else {
                $found = $null
                try {
                    $found = @($native.BssList($iface.Id)) | Where-Object { $_.Bssid -eq $st.Bssid } | Select-Object -First 1
                } catch {}
                $script:cachedWatchAp = $found
                $found
            }
            $freqKhz = if ($ap) { [uint32]$ap.Frequency } else { [uint32]0 }
            $bandName = if ($freqKhz -gt 0) { Get-Band $freqKhz } else { 'Unknown' }
            $ch = if ($freqKhz -gt 0) { Get-WifiChannel $freqKhz } else { $null }
            $phy = Get-PhyLabel $st.PhyType $bandName
            $ssidText = if ($ap) { $ap.Name } elseif ($st.Profile) { $st.Profile } else { '' }
            return [pscustomobject]@{
                connected = $true
                adapter   = $iface.Description
                ssid      = Format-SafeText $ssidText
                band      = $bandName
                channel   = $ch
                phy       = $phy
                bssid     = $st.Bssid
                freq_mhz  = if ($freqKhz -gt 0) { [math]::Round($freqKhz / 1000.0, 1) } else { 0 }
                rssi_dbm  = if ($ap) { $ap.Rssi } else { $null }
                signal    = [int]$st.Quality
                rx_mbps   = [math]::Round($st.Rx / 1000.0, 1)
                tx_mbps   = [math]::Round($st.Tx / 1000.0, 1)
            }
        }

        if ($Status) {
            $cur = & $getLiveStatus
            $roamProp = Get-RoamingProperty $properties
            $prefProp = $properties | Where-Object { $_.DisplayName -match '(?i)preferred.*band|band.*prefer' -or $_.RegistryKeyword -match '(?i)prefer.*band' } | Select-Object -First 1
            if ($Json) {
                [pscustomobject]@{
                    os = 'windows'; user = $currentUser; is_admin = $isAdmin
                    connection = $cur
                    preferred_band = if ($prefProp) { [string]$prefProp.DisplayValue } else { $null }
                    roaming = if ($roamProp) { [string]$roamProp.DisplayValue } else { $null }
                } | ConvertTo-Json -Depth 6
            } elseif (-not $cur.connected) {
                Write-Host "Adapter '$($cur.adapter)' is currently disconnected." -ForegroundColor Yellow
            } else {
                $chStr = if ($null -ne $cur.channel) { "Ch $($cur.channel)" } else { 'Ch ?' }
                $phyStr = if ($cur.phy) { " | $($cur.phy)" } else { '' }
                $rssiStr = if ($null -ne $cur.rssi_dbm) { " ($($cur.rssi_dbm) dBm)" } else { '' }
                Write-Host ("Connected: {0} | {1} ({2}){3} | BSSID {4} | Signal {5}%{6} | RX {7} / TX {8} Mbps" -f $cur.ssid, $cur.band, $chStr, $phyStr, $cur.bssid, $cur.signal, $rssiStr, $cur.rx_mbps, $cur.tx_mbps) -ForegroundColor Green
                if ($prefProp) { Write-Host "  Driver Preferred Band: $($prefProp.DisplayValue)" }
                if ($roamProp) { Write-Host "  Driver Roaming:        $($roamProp.DisplayValue)" }
            }
            return
        }

        # Watch mode: live polling with roaming event detection.
        Write-Ui "Watching Wi-Fi on '$($iface.Description)' every $Interval s (Ctrl+C to stop)..." 'Cyan'
        $prevBand = $null
        $prevBssid = $null
        $iter = 0
        while ($Count -eq 0 -or $iter -lt $Count) {
            $iter++
            $ts = (Get-Date).ToString('HH:mm:ss')
            $cur = & $getLiveStatus
            $roamEvent = $null
            if ($cur.connected) {
                if ($prevBssid -and ($cur.bssid -ne $prevBssid -or $cur.band -ne $prevBand)) {
                    $roamEvent = "ROAM DETECTED: $prevBand ($prevBssid) -> $($cur.band) ($($cur.bssid))"
                }
                $prevBand = $cur.band
                $prevBssid = $cur.bssid
            } else {
                if ($prevBssid) { $roamEvent = "DISCONNECTED from $prevBand ($prevBssid)" }
                $prevBand = $null
                $prevBssid = $null
            }
            if ($Json) {
                [pscustomobject]@{ timestamp = $ts; iteration = $iter; connection = $cur; event = $roamEvent } | ConvertTo-Json -Compress -Depth 5
            } else {
                if ($cur.connected) {
                    $chStr = if ($null -ne $cur.channel) { "Ch $($cur.channel)" } else { 'Ch ?' }
                    $phyStr = if ($cur.phy) { " $($cur.phy)" } else { '' }
                    Write-Host ("[{0}] {1} | {2} ({3}{4}) | {5} | {6}% | RX {7} / TX {8} Mbps" -f $ts, $cur.ssid, $cur.band, $chStr, $phyStr, $cur.bssid, $cur.signal, $cur.rx_mbps, $cur.tx_mbps)
                } else {
                    Write-Host "[$ts] Disconnected" -ForegroundColor Yellow
                }
                if ($roamEvent) {
                    Write-Host "  >>> $roamEvent" -ForegroundColor Magenta
                }
            }
            if ($Count -gt 0 -and $iter -ge $Count) { break }
            Start-Sleep -Seconds $Interval
        }
        return
    }

    # Warn if driver settings are currently blocking a band or causing aggressive disconnects.
    if (-not $Json) {
        foreach ($p in $properties) {
            if (Get-ModeBand $p) {
                $disIdx = Get-DisabledPropertyIndex $p
                if ($disIdx -ge 0 -and ([string]$p.RegistryValue -eq [string]$p.ValidRegistryValues[$disIdx])) {
                    Write-Warning "$($p.DisplayName) is currently Disabled. Networks on that band will not appear until re-enabled (run with -ResetDefaults in an Admin terminal)."
                }
            }
            if (($p.DisplayName -match '(?i)roam' -or $p.RegistryKeyword -match '(?i)roam') -and $p.DisplayValue -match '(?i)highest') {
                Write-Warning "$($p.DisplayName) is set to '$($p.DisplayValue)', which can cause frequent Wi-Fi disconnects. Run with -Roaming medium or -ResetDefaults in an Admin terminal."
            }
        }
    }

    # Step 1: Scan available networks & access points (with retry if driver was mid-transition).
    Write-Ui 'Scanning available Wi-Fi networks...'
    $aps = @()
    for ($scanTry = 1; $scanTry -le 2; $scanTry++) {
        Wait-WlanIdleOrConnected $native $iface.Id 6
        try {
            $native.Scan($iface.Id)
        } catch {
            if ($_.Exception -is [System.ComponentModel.Win32Exception] -and $_.Exception.NativeErrorCode -in @(21, 5023, 1168)) {
                throw 'Wi-Fi radio appears to be turned off (check Airplane Mode or the Wi-Fi toggle in Windows Quick Settings).'
            }
            throw
        }
        Start-Sleep -Seconds 4
        $aps = @($native.BssList($iface.Id))
        if ($aps.Count -gt 0) { break }
    }
    if (-not $aps.Count) { throw 'No visible networks. Check Wi-Fi, Location permission, and enabled driver bands.' }

    $availList = @($native.AvailableNetworks($iface.Id))
    $savedList = @($native.Profiles($iface.Id))

    $availByHex = @{}
    foreach ($av in $availList) {
        if (-not $availByHex.ContainsKey($av.Hex)) { $availByHex[$av.Hex] = $av }
    }
    $savedByHex = @{}
    foreach ($sp in $savedList) {
        if (-not $savedByHex.ContainsKey($sp.Hex)) { $savedByHex[$sp.Hex] = @() }
        $savedByHex[$sp.Hex] += $sp
    }

    $networks = @($aps | Group-Object Hex | Sort-Object { ($_.Group | Measure-Object Quality -Maximum).Maximum } -Descending)
    $describeNetwork = { param($g)
        $bands = @($g.Group | ForEach-Object { Get-Band $_.Frequency } | Sort-Object -Unique)
        $channels = @($g.Group | ForEach-Object { Get-WifiChannel $_.Frequency } | Where-Object { $null -ne $_ } | Sort-Object -Unique)
        $phys = @($g.Group | ForEach-Object { Get-PhyLabel $_.PhyType (Get-Band $_.Frequency) } | Where-Object { $_ } | Sort-Object -Unique)
        $maxQ = ($g.Group | Measure-Object Quality -Maximum).Maximum
        $av = $availByHex[$g.Name]
        $secLabel = if ($av) { Get-AuthLabel $av.Auth $av.Secured } elseif ($g.Group[0].Secured) { 'Secured' } else { 'Open' }
        $savedTag = if ($savedByHex.ContainsKey($g.Name)) { '[Saved]' } else { '[New]' }
        $chPart = if ($channels.Count) { " | Ch $($channels -join ',')" } else { '' }
        $phyPart = if ($phys.Count) { " | $($phys -join '/')" } else { '' }
        '{0} {1} | {2}{3}{4} | {5} | strongest {6}%' -f $savedTag, (Format-SafeText $g.Group[0].Name), ($bands -join ', '), $chPart, $phyPart, $secLabel, $maxQ
    }

    if ($ScanOnly) {
        if ($Json) {
            $jsonNets = @($networks | ForEach-Object {
                $g = $_
                $av = $availByHex[$g.Name]
                $secLabel = if ($av) { Get-AuthLabel $av.Auth $av.Secured } elseif ($g.Group[0].Secured) { 'Secured' } else { 'Open' }
                [pscustomobject]@{
                    ssid      = Format-SafeText $g.Group[0].Name
                    ssid_hex  = $g.Name
                    saved     = $savedByHex.ContainsKey($g.Name)
                    security  = $secLabel
                    bands     = @($g.Group | ForEach-Object { Get-Band $_.Frequency } | Sort-Object -Unique)
                    strongest = ($g.Group | Measure-Object Quality -Maximum).Maximum
                    access_points = @($g.Group | Sort-Object Quality -Descending | ForEach-Object {
                        $b = Get-Band $_.Frequency
                        [pscustomobject]@{
                            bssid    = $_.Bssid
                            band     = $b
                            channel  = Get-WifiChannel $_.Frequency
                            freq_mhz = [math]::Round($_.Frequency / 1000.0, 1)
                            phy      = Get-PhyLabel $_.PhyType $b
                            signal   = [int]$_.Quality
                            rssi_dbm = [int]$_.Rssi
                        }
                    })
                }
            })
            [pscustomobject]@{ os = 'windows'; adapter = $iface.Description; count = $jsonNets.Count; networks = $jsonNets } | ConvertTo-Json -Depth 6
        } else {
            foreach ($g in $networks) { Write-Host (& $describeNetwork $g) }
            Write-Host 'Read-only scan complete; no adapter settings changed.'
        }
        return
    }

    # Apply saved preset automatically if -ApplyPresets was requested.
    if ($ApplyPresets) {
        $presets = Read-Presets $presetsFile
        if ($presets.Count -eq 0) { throw "No saved presets found in '$presetsFile'. Save one with -SavePreset -Ssid <name> -Band <band>." }
        $matchedNet = $null
        $matchedPreset = $null
        foreach ($g in $networks) {
            $name = $g.Group[0].Name
            if ($presets.ContainsKey($name)) {
                $matchedNet = $g
                $matchedPreset = $presets[$name]
                break
            }
        }
        if (-not $matchedNet) { throw 'None of your saved SSID presets are visible in the current Wi-Fi scan.' }
        $Ssid = $matchedPreset.Ssid
        $Band = $matchedPreset.Band
        if (-not $Mode) {
            $Mode = if ($matchedPreset.Mode -in @('PreferBand', 'BandOnly') -and -not $isAdmin) {
                Write-Warning "Preset for '$(Format-SafeText $Ssid)' specifies '$($matchedPreset.Mode)', which requires Administrator. Falling back to 'BssidOnly' for this session."
                'BssidOnly'
            } else {
                $matchedPreset.Mode
            }
        }
        Write-Host ("Applying preset for '{0}': {1} ({2})" -f (Format-SafeText $Ssid), $Band, $Mode) -ForegroundColor Cyan
    }

    # Step 2: Select Wi-Fi network.
    if ($SsidHex) {
        $targetHex = $SsidHex.ToUpperInvariant()
        $network = $networks | Where-Object { $_.Name -eq $targetHex } | Select-Object -First 1
        if (-not $network) { throw 'Selected network was not found in the current Wi-Fi scan.' }
        Write-Host ("Selected network: " + (& $describeNetwork $network))
    } elseif ($Ssid) {
        $network = $networks | Where-Object { $_.Group[0].Name -eq $Ssid } | Select-Object -First 1
        if (-not $network) {
            $network = $networks | Where-Object { $_.Group[0].Name.IndexOf($Ssid, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1
        }
        if (-not $network) { throw "Network '$(Format-SafeText $Ssid)' was not found in the current Wi-Fi scan." }
        Write-Host ("Selected network: " + (& $describeNetwork $network))
    } else {
        $network = Select-Item $networks 'Select Wi-Fi network' $describeNetwork
    }

    $ssidName = $network.Group[0].Name
    $safeSsid = Format-SafeText $ssidName
    $ssidHex = $network.Name
    $avInfo = $availByHex[$ssidHex]
    $isSecured = if ($avInfo) { $avInfo.Secured } else { $network.Group[0].Secured }
    $authAlgo = if ($avInfo) { [uint32]$avInfo.Auth } else { [uint32]7 }
    $cipherAlgo = if ($avInfo) { [uint32]$avInfo.Cipher } else { [uint32]4 }

    # Step 3: Check saved credentials or securely prompt & encrypt new credentials via Windows WLAN DPAPI.
    $profiles = if ($savedByHex.ContainsKey($ssidHex)) { @($savedByHex[$ssidHex]) } else { @() }
    $profile = $null
    if ($profiles.Count -ge 1) {
        $profile = if ($profiles.Count -eq 1) { $profiles[0] } else { Select-Item $profiles 'Select saved profile' { param($p) Format-SafeText $p.Name } }
        Write-Host "Using saved encrypted Windows profile: $(Format-SafeText $profile.Name)" -ForegroundColor Cyan
    } else {
        if ($authAlgo -in @(3, 6, 8, 11)) {
            throw "Network '$safeSsid' uses Enterprise (802.1X) authentication. Connect once via Windows Wi-Fi Settings, then rerun this script."
        }
        if ($authAlgo -eq 2) {
            throw "Network '$safeSsid' uses legacy WEP/Shared authentication, which is unsupported. Connect via Windows Wi-Fi Settings if required."
        }
        if ($authAlgo -eq 10) {
            Write-Host "Creating Enhanced Open (OWE) profile for '$safeSsid'..."
            $createdName = $native.SaveProfile($iface.Id, $ssidName, $ssidHex, 10, 4, $null)
            $profile = [pscustomobject]@{ Name = $createdName; Hex = $ssidHex }
        } elseif ($isSecured) {
            Write-Host "No saved profile found for '$safeSsid' ($(Get-AuthLabel $authAlgo $isSecured))."
            $securePass = $null
            try {
                $securePass = Read-Host "Enter Wi-Fi password for '$safeSsid' (input is hidden)" -AsSecureString
                if (-not $securePass -or $securePass.Length -lt 8 -or $securePass.Length -gt 63) {
                    throw 'Wi-Fi passphrase must be between 8 and 63 characters.'
                }
                $createdName = $native.SaveProfile($iface.Id, $ssidName, $ssidHex, $authAlgo, $cipherAlgo, $securePass)
            } finally {
                if ($securePass) { $securePass.Dispose() }
            }
            $isEncrypted = $native.VerifyProfileEncrypted($iface.Id, $createdName)
            if ($isEncrypted) {
                Write-Host "Credentials saved and encrypted by Windows WLAN DPAPI for '$safeSsid'." -ForegroundColor Green
            } else {
                Write-Host "Profile saved for '$safeSsid'." -ForegroundColor Green
            }
            $profile = [pscustomobject]@{ Name = $createdName; Hex = $ssidHex }
        } else {
            Write-Warning "Network '$safeSsid' is OPEN (unencrypted). Traffic on open Wi-Fi can be intercepted."
            $rawConfirm = Read-Host "Connect to unencrypted network '$safeSsid'? (Y/N)"
            if ($null -eq $rawConfirm -or $rawConfirm.Trim() -notmatch '^(?i)y(es)?$') {
                throw [OperationCanceledException]::new('Cancelled open network connection.')
            }
            Write-Host "Creating manual-connect open Wi-Fi profile for '$safeSsid'..."
            $createdName = $native.SaveProfile($iface.Id, $ssidName, $ssidHex, 1, 0, $null)
            $profile = [pscustomobject]@{ Name = $createdName; Hex = $ssidHex }
        }
    }

    # Step 4: Check and display available bands for this Wi-Fi network and pick band + AP.
    $bandGroups = @($network.Group | Group-Object { Get-Band $_.Frequency } | Sort-Object Name)
    Write-Host ''
    Write-Host "Available bands for '$safeSsid':" -ForegroundColor Cyan
    $describeBand = { param($g)
        '{0} | {1} access point(s) | strongest {2}%' -f $g.Name, $g.Count, (($g.Group | Measure-Object Quality -Maximum).Maximum)
    }
    $describeAp = { param($ap)
        $b = Get-Band $ap.Frequency
        $ch = Get-WifiChannel $ap.Frequency
        $chTxt = if ($null -ne $ch) { "Ch $ch" } else { '{0:0.###} MHz' -f ($ap.Frequency / 1000) }
        $phyTxt = Get-PhyLabel $ap.PhyType $b
        $phySeg = if ($phyTxt) { " | $phyTxt" } else { '' }
        '{0} | {1} ({2:0.###} MHz){3} | {4}% | {5} dBm' -f $ap.Bssid, $chTxt, ($ap.Frequency / 1000), $phySeg, $ap.Quality, $ap.Rssi
    }

    if ($AutoBest) {
        $target = Select-BestBandAp $network.Group $MinSignal
        $bestBandName = Get-Band $target.Frequency
        $selectedBand = $bandGroups | Where-Object { $_.Name -eq $bestBandName } | Select-Object -First 1
        Write-Host ("Auto-best selected: {0} | {1}" -f $bestBandName, (& $describeAp $target)) -ForegroundColor Cyan
    } else {
        if ($Band) {
            $normalizedBand = Resolve-BandName $Band
            $selectedBand = $bandGroups | Where-Object { $_.Name -eq $normalizedBand -or $_.Name -like "*$normalizedBand*" } | Select-Object -First 1
            if (-not $selectedBand) { throw "Band '$Band' is not currently observed for '$safeSsid'. Observed: $(($bandGroups.Name) -join ', ')" }
            Write-Host ("Selected band: " + (& $describeBand $selectedBand))
        } else {
            $selectedBand = Select-Item $bandGroups 'Select band to fix to' $describeBand
        }

        $sortedAps = @($selectedBand.Group | Sort-Object Quality -Descending)
        if (($Ssid -or $SsidHex) -and $Band) {
            $target = $sortedAps[0]
            Write-Host ("Selected access point: " + (& $describeAp $target))
        } else {
            $target = Select-Item $sortedAps 'Select access point' $describeAp
        }
    }

    # Step 5: Discover universal adapter controls and let user choose how to fix to the band (RBAC-filtered).
    $preference = $properties | Where-Object { $_.DisplayName -match '(?i)preferred.*band|band.*prefer' -or $_.RegistryKeyword -match '(?i)prefer.*band' } | Select-Object -First 1
    $preferenceIndex = -1
    if ($preference) {
        $token = switch ($selectedBand.Name) { '2.4 GHz' { '2[.,]?4\s*G' } '5 GHz' { '(?<![\d.])5\s*G' } '6 GHz' { '(?<![\d.])6\s*G' } default { '(?!)' } }
        for ($i = 0; $i -lt $preference.ValidDisplayValues.Count; $i++) {
            if ($preference.ValidDisplayValues[$i] -match $token) { $preferenceIndex = $i; break }
        }
    }

    $modes = @($properties | Where-Object { (Get-ModeBand $_) -and (Get-DisabledPropertyIndex $_) -ge 0 })
    $selectedMode = @($modes | Where-Object { (Get-ModeBand $_) -eq $selectedBand.Name })
    $combinedMode = if (-not ($selectedMode.Count -eq 1 -and $modes.Count -ge 2)) { Find-CombinedWirelessModeValue $properties $selectedBand.Name } else { $null }

    $optionItems = @(
        [pscustomobject]@{ Key = 'BssidOnly'; Label = "Fix to $($selectedBand.Name) access point for this session (standard user mode)" }
    )
    if ($isAdmin) {
        if ($preferenceIndex -ge 0) {
            $optionItems += [pscustomobject]@{ Key = 'PreferBand'; Label = "Prefer $($selectedBand.Name) permanently (adapter-wide; fallback allowed; Admin)" }
        }
        if (($selectedMode.Count -eq 1 -and $modes.Count -ge 2) -or $combinedMode) {
            $optionItems += [pscustomobject]@{ Key = 'BandOnly'; Label = "Lock to $($selectedBand.Name) only permanently (adapter-wide; disables other bands; Admin)" }
        }
    } elseif ($preferenceIndex -ge 0 -or ($selectedMode.Count -eq 1 -and $modes.Count -ge 2) -or $combinedMode) {
        Write-Host 'Note: Permanent adapter-wide modes (PreferBand / BandOnly) are restricted to an elevated Administrator terminal.' -ForegroundColor DarkYellow
    }

    if ($Mode) {
        $choiceObj = $optionItems | Where-Object { $_.Key -eq $Mode } | Select-Object -First 1
        if (-not $choiceObj) { throw "Mode '$Mode' is not available for this adapter or user role." }
        Write-Host "Selected mode: $($choiceObj.Label)"
    } elseif ($AutoBest) {
        $choiceObj = $optionItems[0]
        Write-Host "Selected mode: $($choiceObj.Label)"
    } else {
        $choiceObj = Select-Item $optionItems 'Select band fixing mode' { param($o) $o.Label }
    }

    if ($SavePreset) {
        $presets = Read-Presets $presetsFile
        $presets[$ssidName] = [pscustomobject]@{ Ssid = $ssidName; Band = $selectedBand.Name; Mode = $choiceObj.Key; Updated = (Get-Date).ToString('o') }
        Write-Presets $presets $presetsFile
        Write-Host "Saved preset: '$safeSsid' -> $($selectedBand.Name) ($($choiceObj.Key))" -ForegroundColor Green
    }

    if ($choiceObj.Key -ne 'BssidOnly') {
        Assert-Admin $isAdmin $currentUser $choiceObj.Key
        $changes = @()
        if ($preferenceIndex -ge 0) {
            $changes += [pscustomobject]@{ Property = $preference; Value = @([string]$preference.ValidRegistryValues[$preferenceIndex]) }
        }
        if ($selectedMode.Count -eq 1 -and $modes.Count -ge 2) {
            foreach ($p in $modes) {
                $disIdx = Get-DisabledPropertyIndex $p
                $curIsDisabled = ($disIdx -ge 0 -and ([string]$p.RegistryValue -eq [string]$p.ValidRegistryValues[$disIdx]))
                if ($choiceObj.Key -eq 'BandOnly' -and (Get-ModeBand $p) -ne $selectedBand.Name) {
                    if ($disIdx -ge 0) {
                        $changes += [pscustomobject]@{ Property = $p; Value = @([string]$p.ValidRegistryValues[$disIdx]) }
                    }
                } elseif ($curIsDisabled) {
                    $defVal = Get-DefaultEnabledValue $p
                    if (-not $defVal) {
                        throw "Cannot safely enable $($p.DisplayName). Enable it in Device Manager first."
                    }
                    $changes += [pscustomobject]@{ Property = $p; Value = $defVal }
                }
            }
        } elseif ($choiceObj.Key -eq 'BandOnly' -and $combinedMode) {
            $changes += [pscustomobject]@{ Property = $combinedMode.Property; Value = $combinedMode.Value }
        }

        if ($changes.Count -gt 0) {
            $snapshot = Save-AdapterBackup $backupFile $changes
            $pendingChanges = @($changes | Where-Object { ([string]$_.Property.RegistryValue) -ne ([string]$_.Value[0]) })
            if ($pendingChanges.Count -eq 0) {
                Write-Host "Adapter driver settings already match $($choiceObj.Key) ($($selectedBand.Name)); skipping adapter restart." -ForegroundColor Cyan
            } else {
                Write-Host 'Applying permanent adapter settings (this briefly reconnects Wi-Fi)...'
                try {
                    foreach ($c in $pendingChanges) { Set-DriverValue $adapter $c.Property $c.Value }
                    Restart-NetAdapter -Name $adapter.Name -Confirm:$false
                    Wait-AdapterReady $adapter.Name
                    Wait-WlanIdleOrConnected $native $iface.Id 10
                    $null = Ensure-TargetInScanCache $native $iface.Id $target.Hex 3
                    $aps = @($native.BssList($iface.Id))
                } catch {
                    foreach ($p in $snapshot) {
                        try { Set-DriverValue $adapter $p @($p.RegistryValue) } catch {}
                    }
                    try {
                        Restart-NetAdapter -Name $adapter.Name -Confirm:$false
                        Wait-AdapterReady $adapter.Name
                    } catch {}
                    throw
                }
            }
        }
    }

    # Step 6: Connect to the chosen band's BSSID (with automatic fallback to profile connect for WDI drivers) and verify.
    Write-Host "Connecting to '$safeSsid' on $($selectedBand.Name) ($($target.Bssid))..."
    $null = Ensure-TargetInScanCache $native $iface.Id $target.Hex 3
    $preState = $native.Status($iface.Id)
    $previousProfile = if ($preState.State -eq 1 -and $preState.Profile -and $preState.Hex -ne $target.Hex) { [string]$preState.Profile } else { '' }
    if ($preState.State -eq 1 -and $preState.Hex -ne $target.Hex) {
        # Cleanly disconnect competing auto-connected profile (e.g. another saved SSID on the same router) before switching.
        $native.Disconnect($iface.Id)
        for ($d = 0; $d -lt 6; $d++) {
            Start-Sleep -Milliseconds 350
            if ($native.Status($iface.Id).State -ne 1) { break }
        }
    }

    $verified = $false
    $state = $null
    $failureHint = $null
    $isInteractivePrompt = (-not $Json) -and (-not $Ssid) -and (-not $SsidHex) -and (-not $ApplyPresets)

    for ($credAttempt = 1; $credAttempt -le 2; $credAttempt++) {
        $connectStart = Get-Date
        $failureHint = $null
        $bssidPinAccepted = $true
        try {
            $native.Connect($iface.Id, $profile.Name, $target.Bssid)
        } catch {
            $bssidPinAccepted = $false
            Write-Host "Direct BSSID pin rejected by driver ($($_.Exception.Message)); falling back to standard profile connection..." -ForegroundColor Yellow
        }

        if ($bssidPinAccepted) {
            for ($i = 0; $i -lt 8; $i++) {
                Start-Sleep -Seconds 1
                $state = $native.Status($iface.Id)
                if ($state.State -eq 1 -and $state.Hex -eq $target.Hex -and $state.Bssid -eq $target.Bssid) {
                    $verified = $true
                    break
                }
                if ($i -ge 2) {
                    $failureHint = Get-WlanFailureHint $connectStart $ssidName
                    if ($failureHint -eq 'PSK_MISMATCH') { break }
                }
            }
            if (-not $verified -and $state -and $state.State -eq 1 -and $state.Hex -eq $target.Hex) {
                $verified = $true
            }
        }

        if (-not $verified -and $failureHint -ne 'PSK_MISMATCH') {
            if ($bssidPinAccepted) {
                Write-Host 'Direct BSSID pin not honored by driver; falling back to standard profile connection...' -ForegroundColor Yellow
            }
            $null = Ensure-TargetInScanCache $native $iface.Id $target.Hex 2
            $curSt = $native.Status($iface.Id)
            if ($curSt.State -eq 1 -and $curSt.Hex -ne $target.Hex) {
                $native.Disconnect($iface.Id)
                Start-Sleep -Seconds 1
            }
            $connectStart2 = Get-Date
            $native.ConnectProfile($iface.Id, $profile.Name)
            for ($i = 0; $i -lt 12; $i++) {
                Start-Sleep -Seconds 1
                $state = $native.Status($iface.Id)
                if ($state.State -eq 1 -and $state.Hex -eq $target.Hex) {
                    $verified = $true
                    break
                }
                if ($i -ge 2) {
                    $failureHint = Get-WlanFailureHint $connectStart2 $ssidName
                    if ($failureHint -eq 'PSK_MISMATCH') { break }
                }
            }
        }

        if ($verified) { break }

        if ($failureHint -eq 'PSK_MISMATCH' -and $isSecured -and $credAttempt -eq 1 -and $isInteractivePrompt) {
            Write-Warning "Saved Wi-Fi password for '$safeSsid' was rejected by the router (wrong or changed password)."
            $newPass = $null
            try {
                $newPass = Read-Host "Enter updated Wi-Fi password for '$safeSsid' (hidden, or press Enter to cancel)" -AsSecureString
                if (-not $newPass -or $newPass.Length -eq 0) { break }
                if ($newPass.Length -lt 8 -or $newPass.Length -gt 63) {
                    Write-Warning 'Wi-Fi passphrase must be between 8 and 63 characters.'
                    break
                }
                $createdName = $native.SaveProfile($iface.Id, $ssidName, $ssidHex, $authAlgo, $cipherAlgo, $newPass, $true)
                $profile = [pscustomobject]@{ Name = $createdName; Hex = $ssidHex }
                Write-Host "Updated encrypted Windows profile for '$safeSsid'; retrying connection..." -ForegroundColor Cyan
                $null = Ensure-TargetInScanCache $native $iface.Id $target.Hex 2
            } finally {
                if ($newPass) { $newPass.Dispose() }
            }
        } else {
            break
        }
    }

    if ($verified) {
        $connectedAp = $aps | Where-Object { $_.Bssid -eq $state.Bssid } | Select-Object -First 1
        if (-not $connectedAp) {
            try {
                $aps = @($native.BssList($iface.Id))
                $connectedAp = $aps | Where-Object { $_.Bssid -eq $state.Bssid } | Select-Object -First 1
            } catch {}
        }
        $actualBand = if ($connectedAp) { Get-Band $connectedAp.Frequency } else { 'Unknown band' }
        $actualCh = if ($connectedAp) { Get-WifiChannel $connectedAp.Frequency } else { $null }
        $chTag = if ($null -ne $actualCh) { " (Ch $actualCh)" } else { '' }
        $phyTag = Get-PhyLabel $state.PhyType $actualBand
        $phySeg = if ($phyTag) { " | $phyTag" } else { '' }
        $bandMatched = ($actualBand -eq $selectedBand.Name)
        $color = if ($bandMatched) { 'Green' } else { 'Yellow' }
        Write-Host ('Connected and verified: {0} | {1}{2}{3} | BSSID {4} | Signal {5}% | RX {6:0.#} / TX {7:0.#} Mbps' -f $safeSsid, $actualBand, $chTag, $phySeg, $state.Bssid, $state.Quality, ($state.Rx / 1000), ($state.Tx / 1000)) -ForegroundColor $color
        Write-Host 'Link rates are negotiated Wi-Fi rates, not measured internet throughput.'
        if (-not $bandMatched) {
            Write-Warning "Connected on $actualBand instead of requested $($selectedBand.Name). Your Wi-Fi driver ignored session BSSID pinning; run in an Administrator terminal with PreferBand or BandOnly mode to enforce $($selectedBand.Name)."
        } elseif ($choiceObj.Key -eq 'BssidOnly') {
            Write-Host 'Note: Session mode does not change driver settings; Windows may roam on future reconnects.'
        }
    } else {
        if ($failureHint -eq 'PSK_MISMATCH') {
            Write-Warning "Connection to '$safeSsid' failed: the saved Wi-Fi password was rejected by the router (PSK mismatch). Forget '$safeSsid' in Windows Wi-Fi Settings or rerun interactively to enter the new password."
        } elseif ($failureHint) {
            Write-Warning "Connection to '$safeSsid' failed ($failureHint)."
        } else {
            Write-Warning "Could not verify Wi-Fi connection to '$safeSsid' within 20 seconds. Check the Wi-Fi password or signal strength."
        }
        if ($previousProfile) {
            Write-Host "Reconnecting to previous working Wi-Fi profile '$(Format-SafeText $previousProfile)'..." -ForegroundColor Cyan
            try {
                Wait-WlanIdleOrConnected $native $iface.Id 6
                try { $native.Scan($iface.Id) } catch {}
                Start-Sleep -Seconds 3
                $native.ConnectProfile($iface.Id, $previousProfile)
                for ($r = 0; $r -lt 8; $r++) {
                    Start-Sleep -Seconds 1
                    if ($native.Status($iface.Id).State -eq 1) { break }
                }
            } catch {}
        }
        $netshExe = Join-Path $env:SystemRoot 'System32\netsh.exe'
        if (Test-Path -LiteralPath $netshExe) { & $netshExe wlan show interfaces }
        if ($choiceObj.Key -ne 'BssidOnly') {
            Write-Host 'Use -Restore or -ResetDefaults in an Admin terminal to revert adapter settings.'
        }
    }
} catch {
    $msg = $_.Exception.Message
    Write-Host $msg -ForegroundColor Red
    if ($_.Exception -is [System.ComponentModel.Win32Exception] -and $_.Exception.NativeErrorCode -eq 5) {
        Write-Host 'Access was denied while scanning Wi-Fi. Opening Windows Location Privacy settings...' -ForegroundColor Yellow
        Start-Process 'ms-settings:privacy-location' -ErrorAction SilentlyContinue
    } elseif ($_.Exception -isnot [OperationCanceledException] -and $msg -notlike 'Access denied:*') {
        Write-Host 'If scanning is denied, enable Location access in Windows Settings and ensure WLAN AutoConfig is running.'
    }
    throw
} finally {
    if ($native) { $native.Dispose() }
}

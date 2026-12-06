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
    [switch]$Restore,
    [switch]$ResetDefaults
)

$ErrorActionPreference = 'Stop'

# Universal Windows 11 WLAN Band Picker (PowerShell 5.1 & 7, any Wi-Fi adapter).
# Uses native wlanapi.dll to avoid localized netsh parsing, preserve exact SSID bytes,
# encrypt new credentials via Windows WLAN DPAPI in memory (never plaintext on disk),
# and enforce strict role-based access (admin commands require an elevated Admin terminal).
if (-not ('WifiPicker.NativeV3' -as [type])) {
    $compileOptions = @{}
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        $compileOptions.ReferencedAssemblies = @('System.dll', 'System.Core.dll', 'System.Xml.dll')
    }
    Add-Type @compileOptions -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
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
        public uint Frequency, Quality;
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
        public uint State, Quality, Rx, Tx;
        public string Hex, Bssid, Profile;
    }

    public sealed class NativeV3 : IDisposable {
        IntPtr handle;

        [DllImport("wlanapi.dll")] static extern uint WlanOpenHandle(uint v, IntPtr r, out uint n, out IntPtr h);
        [DllImport("wlanapi.dll")] static extern uint WlanCloseHandle(IntPtr h, IntPtr r);
        [DllImport("wlanapi.dll")] static extern void WlanFreeMemory(IntPtr p);
        [DllImport("wlanapi.dll")] static extern uint WlanEnumInterfaces(IntPtr h, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll")] static extern uint WlanScan(IntPtr h, ref Guid g, IntPtr s, IntPtr i, IntPtr r);
        [DllImport("wlanapi.dll")] static extern uint WlanGetAvailableNetworkList(IntPtr h, ref Guid g, uint flags, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll")] static extern uint WlanGetNetworkBssList(IntPtr h, ref Guid g, IntPtr s, uint b, bool security, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll")] static extern uint WlanGetProfileList(IntPtr h, ref Guid g, IntPtr r, out IntPtr p);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)] static extern uint WlanGetProfile(IntPtr h, ref Guid g, string name, IntPtr r, out IntPtr xml, ref uint flags, out uint access);
        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)] static extern uint WlanSetProfile(IntPtr h, ref Guid g, uint flags, string xml, string sec, bool overwrite, IntPtr r, out uint reason);
        [DllImport("wlanapi.dll")] static extern uint WlanConnect(IntPtr h, ref Guid g, ref Parameters p, IntPtr r);
        [DllImport("wlanapi.dll")] static extern uint WlanQueryInterface(IntPtr h, ref Guid g, uint opcode, IntPtr r, out uint size, out IntPtr p, out uint type);

        static void Check(uint code) { if (code != 0) throw new Win32Exception((int)code); }
        static string Hex(byte[] b, uint length) { return BitConverter.ToString(b, 0, (int)length).Replace("-", ""); }

        public NativeV3() { uint n; Check(WlanOpenHandle(2, IntPtr.Zero, out n, out handle)); }
        public void Dispose() { if (handle != IntPtr.Zero) { WlanCloseHandle(handle, IntPtr.Zero); handle = IntPtr.Zero; } }

        public Interface[] Interfaces() {
            IntPtr p; Check(WlanEnumInterfaces(handle, IntPtr.Zero, out p));
            try {
                int count = Marshal.ReadInt32(p);
                var a = new Interface[count];
                int size = Marshal.SizeOf(typeof(Interface));
                for (int i = 0; i < count; i++)
                    a[i] = (Interface)Marshal.PtrToStructure(IntPtr.Add(p, 8 + i * size), typeof(Interface));
                return a;
            } finally { WlanFreeMemory(p); }
        }

        public void Scan(Guid g) { Check(WlanScan(handle, ref g, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero)); }

        public AvailableNetwork[] AvailableNetworks(Guid g) {
            IntPtr p; Check(WlanGetAvailableNetworkList(handle, ref g, 0, IntPtr.Zero, out p));
            try {
                int count = Marshal.ReadInt32(p);
                int size = Marshal.SizeOf(typeof(AvailableNetworkRaw));
                var a = new List<AvailableNetwork>();
                for (int i = 0; i < count; i++) {
                    var n = (AvailableNetworkRaw)Marshal.PtrToStructure(IntPtr.Add(p, 8 + i * size), typeof(AvailableNetworkRaw));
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
            IntPtr p; Check(WlanGetNetworkBssList(handle, ref g, IntPtr.Zero, 3, false, IntPtr.Zero, out p));
            try {
                int count = Marshal.ReadInt32(p, 4);
                int size = Marshal.SizeOf(typeof(Bss));
                var a = new List<AccessPoint>();
                for (int i = 0; i < count; i++) {
                    var b = (Bss)Marshal.PtrToStructure(IntPtr.Add(p, 8 + i * size), typeof(Bss));
                    if (b.Ssid.Length == 0 || b.Ssid.Length > 32) continue;
                    a.Add(new AccessPoint {
                        Name = Encoding.UTF8.GetString(b.Ssid.Bytes, 0, (int)b.Ssid.Length),
                        Hex = Hex(b.Ssid.Bytes, b.Ssid.Length),
                        Bssid = BitConverter.ToString(b.Mac).Replace("-", ":"),
                        Frequency = b.Frequency,
                        Quality = b.Quality,
                        Rssi = b.Rssi,
                        Secured = (b.Capability & 16) != 0
                    });
                }
                return a.ToArray();
            } finally { WlanFreeMemory(p); }
        }

        public SavedProfile[] Profiles(Guid g) {
            IntPtr p; Check(WlanGetProfileList(handle, ref g, IntPtr.Zero, out p));
            var a = new List<SavedProfile>();
            try {
                int count = Marshal.ReadInt32(p);
                int size = Marshal.SizeOf(typeof(ProfileInfo));
                for (int i = 0; i < count; i++) {
                    var info = (ProfileInfo)Marshal.PtrToStructure(IntPtr.Add(p, 8 + i * size), typeof(ProfileInfo));
                    IntPtr xml; uint flags = 0, access;
                    uint code = WlanGetProfile(handle, ref g, info.Name, IntPtr.Zero, out xml, ref flags, out access);
                    if (code != 0) continue;
                    try {
                        var doc = new XmlDocument(); doc.XmlResolver = null;
                        doc.LoadXml(Marshal.PtrToStringUni(xml));
                        var node = doc.SelectSingleNode("/*[local-name()='WLANProfile']/*[local-name()='SSIDConfig']/*[local-name()='SSID']/*[local-name()='hex']");
                        string hex = null;
                        if (node != null) hex = node.InnerText.ToUpperInvariant();
                        else {
                            node = doc.SelectSingleNode("/*[local-name()='WLANProfile']/*[local-name()='SSIDConfig']/*[local-name()='SSID']/*[local-name()='name']");
                            if (node != null) { byte[] bytes = Encoding.UTF8.GetBytes(node.InnerText); hex = Hex(bytes, (uint)bytes.Length); }
                        }
                        if (hex != null) a.Add(new SavedProfile { Name = info.Name, Hex = hex });
                    } finally { WlanFreeMemory(xml); }
                }
                return a.ToArray();
            } finally { WlanFreeMemory(p); }
        }

        public bool VerifyProfileEncrypted(Guid g, string profileName) {
            IntPtr xml; uint flags = 0, access;
            uint code = WlanGetProfile(handle, ref g, profileName, IntPtr.Zero, out xml, ref flags, out access);
            if (code != 0) return false;
            try {
                var doc = new XmlDocument(); doc.XmlResolver = null;
                doc.LoadXml(Marshal.PtrToStringUni(xml));
                var node = doc.SelectSingleNode("/*[local-name()='WLANProfile']/*[local-name()='MSM']/*[local-name()='security']/*[local-name()='sharedKey']/*[local-name()='protected']");
                return node != null && string.Equals(node.InnerText, "true", StringComparison.OrdinalIgnoreCase);
            } finally { WlanFreeMemory(xml); }
        }

        public string SaveProfile(Guid g, string ssidName, string ssidHex, uint authAlgo, uint cipherAlgo, SecureString password) {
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
            bool isWpa3 = false;

            if (password == null || password.Length == 0 || authAlgo == 1) {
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
            string connMode = isOpen ? "manual" : "auto";
            IntPtr bstr = IntPtr.Zero;
            try {
                string keyBlock = "";
                if (!isOpen) {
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
                // bOverwrite=false prevents silently overwriting an existing profile with a colliding name.
                string xml =
                    "<?xml version=\"1.0\"?>" +
                    "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">" +
                    "<name>" + escName + "</name>" +
                    "<SSIDConfig><SSID><hex>" + ssidHex.ToUpperInvariant() + "</hex><name>" + escName + "</name></SSID></SSIDConfig>" +
                    "<connectionType>ESS</connectionType>" +
                    "<connectionMode>" + connMode + "</connectionMode>" +
                    "<MSM><security><authEncryption>" +
                    "<authentication>" + auth + "</authentication>" +
                    "<encryption>" + enc + "</encryption>" +
                    "<useOneX>false</useOneX>" +
                    wpa3Ext +
                    "</authEncryption>" + keyBlock + "</security></MSM>" +
                    "</WLANProfile>";

                uint reason;
                uint code = WlanSetProfile(handle, ref g, 0, xml, null, false, IntPtr.Zero, out reason);
                if (code == 5) {
                    code = WlanSetProfile(handle, ref g, 2, xml, null, false, IntPtr.Zero, out reason);
                }
                if (code != 0 && isWpa3 && !isOpen) {
                    string fallbackXml =
                        "<?xml version=\"1.0\"?>" +
                        "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">" +
                        "<name>" + escName + "</name>" +
                        "<SSIDConfig><SSID><hex>" + ssidHex.ToUpperInvariant() + "</hex><name>" + escName + "</name></SSID></SSIDConfig>" +
                        "<connectionType>ESS</connectionType>" +
                        "<connectionMode>" + connMode + "</connectionMode>" +
                        "<MSM><security><authEncryption>" +
                        "<authentication>WPA2PSK</authentication>" +
                        "<encryption>AES</encryption>" +
                        "<useOneX>false</useOneX>" +
                        "</authEncryption>" + keyBlock + "</security></MSM>" +
                        "</WLANProfile>";
                    code = WlanSetProfile(handle, ref g, 0, fallbackXml, null, false, IntPtr.Zero, out reason);
                    if (code == 5) {
                        code = WlanSetProfile(handle, ref g, 2, fallbackXml, null, false, IntPtr.Zero, out reason);
                    }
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

        public Current Status(Guid g) {
            IntPtr p; uint size, type;
            uint code = WlanQueryInterface(handle, ref g, 7, IntPtr.Zero, out size, out p, out type);
            if (code == 5023) return new Current { State = 0 };
            Check(code);
            try {
                var c = (Connection)Marshal.PtrToStructure(p, typeof(Connection));
                return new Current {
                    State = c.State,
                    Profile = c.Profile,
                    Hex = Hex(c.Association.Ssid.Bytes, c.Association.Ssid.Length),
                    Bssid = BitConverter.ToString(c.Association.Mac).Replace("-", ":"),
                    Quality = c.Association.Quality,
                    Rx = c.Association.Rx,
                    Tx = c.Association.Tx
                };
            } finally { WlanFreeMemory(p); }
        }
    }
}
'@
}

function Format-SafeText([string]$Text) {
    if (-not $Text) { return '' }
    $clean = [regex]::Replace($Text, '\x1B\[[0-9;?]*[ -/]*[@-~]', '')
    return [regex]::Replace($clean, '[\x00-\x1F\x7F]', '?')
}

function Get-Band([uint32]$Frequency) {
    $ghz = $Frequency / 1000000.0
    if ($ghz -ge 2.4 -and $ghz -lt 2.5) { return '2.4 GHz' }
    if ($ghz -ge 4.9 -and $ghz -lt 5.925) { return '5 GHz' }
    if ($ghz -ge 5.925 -and $ghz -le 7.125) { return '6 GHz' }
    if ($ghz -ge 57 -and $ghz -le 71) { return '60 GHz' }
    return ('{0:0.###} GHz (frequency)' -f $ghz)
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
        $answer = (Read-Host "$Prompt (1-$($Items.Count), Q to quit)").Trim()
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

function Get-CurrentUserName {
    return [Security.Principal.WindowsIdentity]::GetCurrent().Name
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

    # 4. Re-enable disabled Wi-Fi adapter when running in an elevated Admin terminal.
    if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        $wifiNics = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -like '*Wi-Fi*' -or $_.InterfaceDescription -match '(?i)wi-?fi|wireless|802\.11|wlan'
        })
        foreach ($nic in $wifiNics) {
            if ($nic.Status -eq 'Disabled' -or $nic.AdminStatus -ne 'Up') {
                if ($isAdmin) {
                    Write-Host "Enabling disabled Wi-Fi adapter '$($nic.Name)'..." -ForegroundColor Yellow
                    Enable-NetAdapter -Name $nic.Name -Confirm:$false -ErrorAction SilentlyContinue
                    Wait-AdapterReady $nic.Name
                } else {
                    Write-Warning "Wi-Fi adapter '$($nic.Name)' is currently disabled. Enable it in Windows Settings."
                }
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

function Get-DefaultEnabledValue($Property) {
    if ($Property.DefaultRegistryValue -and ([string]$Property.DefaultRegistryValue) -ne '0') {
        return @([string]$Property.DefaultRegistryValue)
    }
    if ($Property.DefaultDisplayValue) {
        $idx = [array]::IndexOf([string[]]$Property.ValidDisplayValues, [string]$Property.DefaultDisplayValue)
        if ($idx -ge 0 -and ([string]$Property.ValidRegistryValues[$idx]) -ne '0') {
            return @([string]$Property.ValidRegistryValues[$idx])
        }
    }
    return $null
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

$native = $null
try {
    $isAdmin = Test-Admin
    $currentUser = Get-CurrentUserName
    if ($isAdmin) {
        Write-Host "User: $currentUser | Role: Administrator (elevated terminal - full access)" -ForegroundColor Cyan
    } else {
        Write-Host "User: $currentUser | Role: Standard User (non-elevated terminal - admin commands disabled)" -ForegroundColor DarkYellow
    }

    # Strict RBAC: Admin commands may ONLY run when the current terminal is already elevated as Administrator.
    if (-not $isAdmin) {
        if ($Restore) {
            throw "Access denied: '-Restore' requires an elevated Administrator terminal. Current role: Standard User ($currentUser)."
        }
        if ($ResetDefaults) {
            throw "Access denied: '-ResetDefaults' requires an elevated Administrator terminal. Current role: Standard User ($currentUser)."
        }
        if ($Mode -in @('PreferBand', 'BandOnly')) {
            throw "Access denied: '-Mode $Mode' requires an elevated Administrator terminal. Current role: Standard User ($currentUser)."
        }
    }

    Ensure-WindowsPrerequisites
    $native = [WifiPicker.NativeV3]::new()
    $interfaces = @($native.Interfaces())
    if (-not $interfaces.Count) {
        throw 'No active Wi-Fi adapter found. Make sure Wi-Fi is turned on (hardware switch / Airplane mode off) and a Wi-Fi driver is installed.'
    }
    $iface = Select-Item $interfaces 'Select adapter' { param($v) $v.Description }
    $hasNetAdapter = [bool](Get-Command Get-NetAdapter -ErrorAction SilentlyContinue)
    $adapter = if ($hasNetAdapter) {
        Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { [guid]$_.InterfaceGuid -eq $iface.Id } | Select-Object -First 1
    } else { $null }

    $baseAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { $env:TEMP }
    $backupFolder = Join-Path $baseAppData 'WifiBandPicker'
    $backupFile = Join-Path $backupFolder ($iface.Id.ToString() + '.json')

    if ($Restore) {
        if (-not $isAdmin) { throw "Access denied: '-Restore' requires an elevated Administrator terminal." }
        if (-not $adapter) { throw 'Cannot match WLAN interface to a Windows network adapter for driver restore.' }
        if (-not (Test-Path -LiteralPath $backupFile)) { throw 'No saved driver settings for this adapter. Use -ResetDefaults to restore driver defaults.' }
        $backup = Get-Content -LiteralPath $backupFile -Raw | ConvertFrom-Json
        $liveProps = @(Get-NetAdapterAdvancedProperty -Name $adapter.Name)
        $restoredCount = 0
        foreach ($p in @($backup.Properties | Where-Object { $_ -and $_.RegistryKeyword })) {
            $live = $liveProps | Where-Object { $_.RegistryKeyword -eq $p.RegistryKeyword } | Select-Object -First 1
            if (-not $live) { continue }
            $isAllowedProp = (Get-ModeBand $live) -or
                ($live.DisplayName -match '(?i)preferred.*band|band.*prefer|roam|wireless\s*mode') -or
                ($live.RegistryKeyword -match '(?i)prefer.*band|roam|wirelessmode')
            if (-not $isAllowedProp) {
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
            Write-Host 'Original adapter settings restored. Windows will reconnect normally.'
        } else {
            Write-Warning 'No valid backed-up band settings were found to restore.'
        }
        return
    }

    if ($ResetDefaults) {
        if (-not $isAdmin) { throw "Access denied: '-ResetDefaults' requires an elevated Administrator terminal." }
        if (-not $adapter) { throw 'Cannot match WLAN interface to a Windows network adapter for driver reset.' }
        $allProps = @(Get-NetAdapterAdvancedProperty -Name $adapter.Name)
        $targets = @($allProps | Where-Object {
            (Get-ModeBand $_) -or
            $_.DisplayName -match '(?i)preferred.*band|band.*prefer|roam|wireless\s*mode' -or
            $_.RegistryKeyword -match '(?i)prefer.*band|roam|wirelessmode'
        })
        $resetCount = 0
        foreach ($p in $targets) {
            if (-not $p.DefaultDisplayValue -or $p.DisplayValue -eq $p.DefaultDisplayValue) { continue }
            $idx = [array]::IndexOf([string[]]$p.ValidDisplayValues, [string]$p.DefaultDisplayValue)
            if ($idx -ge 0) {
                Set-DriverValue $adapter $p @([string]$p.ValidRegistryValues[$idx])
                Write-Host "  Reset $($p.DisplayName): '$($p.DisplayValue)' -> '$($p.DefaultDisplayValue)'"
                $resetCount++
            }
        }
        if ($resetCount -gt 0) {
            Restart-NetAdapter -Name $adapter.Name -Confirm:$false
            Wait-AdapterReady $adapter.Name
            Write-Host 'Adapter band and roaming settings reset to driver defaults.'
        } else {
            Write-Host 'Adapter band and roaming settings are already at driver defaults.'
        }
        return
    }

    # Warn if driver settings are currently blocking a band or causing aggressive disconnects.
    $preProps = if ($adapter -and (Get-Command Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue)) {
        @(Get-NetAdapterAdvancedProperty -Name $adapter.Name -ErrorAction SilentlyContinue)
    } else { @() }
    foreach ($p in $preProps) {
        if ((Get-ModeBand $p) -and (Get-DisabledPropertyIndex $p) -ge 0 -and ([string]$p.RegistryValue -eq [string]$p.ValidRegistryValues[(Get-DisabledPropertyIndex $p)])) {
            Write-Warning "$($p.DisplayName) is currently Disabled. Networks on that band will not appear until re-enabled (run with -ResetDefaults in an Admin terminal)."
        }
        if (($p.DisplayName -match '(?i)roam' -or $p.RegistryKeyword -match '(?i)roam') -and $p.DisplayValue -match '(?i)highest') {
            Write-Warning "$($p.DisplayName) is set to '$($p.DisplayValue)', which can cause frequent Wi-Fi disconnects. Run with -ResetDefaults in an Admin terminal to restore the driver default."
        }
    }

    # Step 1: Scan available networks & access points.
    Write-Host 'Scanning available Wi-Fi networks...'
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
        $maxQ = ($g.Group | Measure-Object Quality -Maximum).Maximum
        $av = $availByHex[$g.Name]
        $secLabel = if ($av) { Get-AuthLabel $av.Auth $av.Secured } elseif ($g.Group[0].Secured) { 'Secured' } else { 'Open' }
        $savedTag = if ($savedByHex.ContainsKey($g.Name)) { '[Saved]' } else { '[New]' }
        '{0} {1} | {2} | {3} | strongest {4}%' -f $savedTag, (Format-SafeText $g.Group[0].Name), ($bands -join ', '), $secLabel, $maxQ
    }

    if ($ScanOnly) {
        foreach ($g in $networks) { Write-Host (& $describeNetwork $g) }
        Write-Host 'Read-only scan complete; no adapter settings changed.'
        return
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
            $network = $networks | Where-Object { $_.Group[0].Name -like "*$Ssid*" } | Select-Object -First 1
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
        if ($isSecured) {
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
            $confirmOpen = (Read-Host "Connect to unencrypted network '$safeSsid'? (Y/N)").Trim()
            if ($confirmOpen -notmatch '^(?i)y(es)?$') {
                throw [OperationCanceledException]::new('Cancelled open network connection.')
            }
            Write-Host "Creating manual-connect open Wi-Fi profile for '$safeSsid'..."
            $createdName = $native.SaveProfile($iface.Id, $ssidName, $ssidHex, 1, 0, $null)
            $profile = [pscustomobject]@{ Name = $createdName; Hex = $ssidHex }
        }
    }

    # Step 4: Check and display available bands for this Wi-Fi network and let user pick the band to fix to.
    $bandGroups = @($network.Group | Group-Object { Get-Band $_.Frequency } | Sort-Object Name)
    Write-Host ''
    Write-Host "Available bands for '$safeSsid':" -ForegroundColor Cyan
    $describeBand = { param($g)
        '{0} | {1} access point(s) | strongest {2}%' -f $g.Name, $g.Count, (($g.Group | Measure-Object Quality -Maximum).Maximum)
    }
    if ($Band) {
        $selectedBand = $bandGroups | Where-Object { $_.Name -eq $Band -or $_.Name -like "*$Band*" } | Select-Object -First 1
        if (-not $selectedBand) { throw "Band '$Band' is not currently observed for '$safeSsid'. Observed: $(($bandGroups.Name) -join ', ')" }
        Write-Host ("Selected band: " + (& $describeBand $selectedBand))
    } else {
        $selectedBand = Select-Item $bandGroups 'Select band to fix to' $describeBand
    }

    $sortedAps = @($selectedBand.Group | Sort-Object Quality -Descending)
    if (($Ssid -or $SsidHex) -and $Band) {
        $target = $sortedAps[0]
        Write-Host ('Selected access point: {0} | {1:0.###} MHz | {2}% | {3} dBm' -f $target.Bssid, ($target.Frequency / 1000), $target.Quality, $target.Rssi)
    } else {
        $target = Select-Item $sortedAps 'Select access point' { param($ap)
            '{0} | {1:0.###} MHz | {2}% | {3} dBm' -f $ap.Bssid, ($ap.Frequency / 1000), $ap.Quality, $ap.Rssi
        }
    }

    # Step 5: Discover universal adapter controls and let user choose how to fix to the band (RBAC-filtered).
    $properties = if ($adapter -and (Get-Command Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue)) {
        @(Get-NetAdapterAdvancedProperty -Name $adapter.Name -ErrorAction SilentlyContinue)
    } else { @() }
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
    } else {
        $choiceObj = Select-Item $optionItems 'Select band fixing mode' { param($o) $o.Label }
    }

    if ($choiceObj.Key -ne 'BssidOnly' -and -not $isAdmin) {
        throw "Access denied: '$($choiceObj.Key)' requires an elevated Administrator terminal."
    }

    if ($choiceObj.Key -ne 'BssidOnly') {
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
            Write-Host 'Applying permanent adapter settings (this briefly reconnects Wi-Fi)...'
            New-Item -ItemType Directory -Path $backupFolder -Force | Out-Null
            $snapshot = @($changes | ForEach-Object { [pscustomobject]@{ RegistryKeyword = $_.Property.RegistryKeyword; RegistryValue = @($_.Property.RegistryValue) } })
            if (-not (Test-Path -LiteralPath $backupFile)) {
                [pscustomobject]@{ Properties = $snapshot } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $backupFile -Encoding UTF8
            } else {
                $old = Get-Content -LiteralPath $backupFile -Raw | ConvertFrom-Json
                $merged = @($old.Properties | Where-Object { $_ })
                foreach ($p in $snapshot) { if ($merged.RegistryKeyword -notcontains $p.RegistryKeyword) { $merged += $p } }
                [pscustomobject]@{ Properties = $merged } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $backupFile -Encoding UTF8
            }
            try {
                foreach ($c in $changes) { Set-DriverValue $adapter $c.Property $c.Value }
                Restart-NetAdapter -Name $adapter.Name -Confirm:$false
                Wait-AdapterReady $adapter.Name
                $native.Scan($iface.Id)
                Start-Sleep -Seconds 3
            } catch {
                foreach ($p in $snapshot) { Set-DriverValue $adapter $p @($p.RegistryValue) }
                Restart-NetAdapter -Name $adapter.Name -Confirm:$false
                Wait-AdapterReady $adapter.Name
                throw
            }
        }
    }

    # Step 6: Connect to the chosen band's BSSID (with automatic fallback to profile connect for WDI drivers) and verify.
    Write-Host "Connecting to '$safeSsid' on $($selectedBand.Name) ($($target.Bssid))..."
    $native.Connect($iface.Id, $profile.Name, $target.Bssid)
    $verified = $false
    $state = $null
    for ($i = 0; $i -lt 6; $i++) {
        Start-Sleep -Seconds 1
        $state = $native.Status($iface.Id)
        if ($state.State -eq 1 -and $state.Hex -eq $target.Hex -and $state.Bssid -eq $target.Bssid) {
            $verified = $true
            break
        }
    }

    if (-not $verified) {
        Write-Host 'Direct BSSID pin not honored by driver; falling back to standard profile connection...' -ForegroundColor Yellow
        $native.ConnectProfile($iface.Id, $profile.Name)
        for ($i = 0; $i -lt 15; $i++) {
            Start-Sleep -Seconds 1
            $state = $native.Status($iface.Id)
            if ($state.State -eq 1 -and $state.Hex -eq $target.Hex) {
                $verified = $true
                break
            }
        }
    }

    if ($verified) {
        $connectedAp = $aps | Where-Object { $_.Bssid -eq $state.Bssid } | Select-Object -First 1
        $actualBand = if ($connectedAp) { Get-Band $connectedAp.Frequency } else { $selectedBand.Name }
        $bandMatched = ($actualBand -eq $selectedBand.Name)
        $color = if ($bandMatched) { 'Green' } else { 'Yellow' }
        Write-Host ('Connected and verified: {0} | {1} | BSSID {2} | Signal {3}% | RX {4:0.#} / TX {5:0.#} Mbps' -f $safeSsid, $actualBand, $state.Bssid, $state.Quality, ($state.Rx / 1000), ($state.Tx / 1000)) -ForegroundColor $color
        Write-Host 'Link rates are negotiated Wi-Fi rates, not measured internet throughput.'
        if (-not $bandMatched) {
            Write-Warning "Connected on $actualBand instead of requested $($selectedBand.Name). Your Wi-Fi driver ignored session BSSID pinning; run in an Administrator terminal with PreferBand or BandOnly mode to enforce $($selectedBand.Name)."
        } elseif ($choiceObj.Key -eq 'BssidOnly') {
            Write-Host 'Note: Session mode does not change driver settings; Windows may roam on future reconnects.'
        }
    } else {
        Write-Warning 'Could not verify Wi-Fi connection within 20 seconds. Check the Wi-Fi password or signal strength.'
        netsh wlan show interfaces
        if ($choiceObj.Key -ne 'BssidOnly') {
            Write-Host 'Use -Restore or -ResetDefaults in an Admin terminal to revert adapter settings.'
        }
    }
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    if ($_.Exception -is [System.ComponentModel.Win32Exception] -and $_.Exception.NativeErrorCode -eq 5) {
        Write-Host 'Access was denied while scanning Wi-Fi. Opening Windows Location Privacy settings...' -ForegroundColor Yellow
        Start-Process 'ms-settings:privacy-location' -ErrorAction SilentlyContinue
    } else {
        Write-Host 'If scanning is denied, enable Location access in Windows Settings and ensure WLAN AutoConfig is running.'
    }
    throw
} finally {
    if ($native) { $native.Dispose() }
}

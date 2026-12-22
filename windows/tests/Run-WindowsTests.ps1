#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'Select-WifiBand.ps1'
. $scriptPath -LibraryMode

$script:Passed = 0
$script:Failed = 0
$script:Failures = @()

function Assert-Eq($Actual, $Expected, [string]$Name) {
    if ($Actual -ceq $Expected -or ($null -eq $Actual -and $null -eq $Expected)) {
        $script:Passed++
        Write-Host "  [PASS] $Name" -ForegroundColor Green
    } else {
        $script:Failed++
        $msg = "FAIL: $Name | Expected='$Expected' Actual='$Actual'"
        $script:Failures += $msg
        Write-Host "  [FAIL] $msg" -ForegroundColor Red
    }
}

function Assert-True([bool]$Condition, [string]$Name) {
    if ($Condition) {
        $script:Passed++
        Write-Host "  [PASS] $Name" -ForegroundColor Green
    } else {
        $script:Failed++
        $msg = "FAIL: $Name | Condition was false"
        $script:Failures += $msg
        Write-Host "  [FAIL] $msg" -ForegroundColor Red
    }
}

function Assert-Throws([scriptblock]$Block, [string]$Pattern, [string]$Name) {
    try {
        & $Block
        $script:Failed++
        $msg = "FAIL: $Name | Expected exception matching '$Pattern' but none was thrown"
        $script:Failures += $msg
        Write-Host "  [FAIL] $msg" -ForegroundColor Red
    } catch {
        if ($_.Exception.Message -match $Pattern) {
            $script:Passed++
            Write-Host "  [PASS] $Name" -ForegroundColor Green
        } else {
            $script:Failed++
            $msg = "FAIL: $Name | Exception '$($_.Exception.Message)' did not match '$Pattern'"
            $script:Failures += $msg
            Write-Host "  [FAIL] $msg" -ForegroundColor Red
        }
    }
}

Write-Host '=== 1. Sanitization & Terminal Injection Fuzzing ===' -ForegroundColor Cyan
$esc = [char]27
$bel = [char]7
Assert-Eq (Format-SafeText '') '' 'Empty string'
Assert-Eq (Format-SafeText $null) '' 'Null string'
Assert-Eq (Format-SafeText "${esc}[31mEvil${esc}[0m${bel}Net") 'Evil?Net' 'CSI ANSI + BEL stripped'
Assert-Eq (Format-SafeText "${esc}]0;PwnedTitle${bel}SafeSSID") 'SafeSSID' 'OSC title sequence stripped'
Assert-Eq (Format-SafeText "${esc}]8;;http://evil.test${esc}\Link${esc}]8;;${esc}\") 'Link' 'OSC 8 hyperlink stripped'
Assert-Eq (Format-SafeText "A$([char]0x9B)31mB") 'AB' '8-bit C1 CSI stripped'
Assert-Eq (Format-SafeText "A$([char]0x202E)B") 'AB' 'Unicode RLO BiDi override stripped'
Assert-Eq (Format-SafeText "A${esc}P1;2|x${esc}\B") 'AB' 'DCS escape stripped'
Assert-Eq (Format-SafeText "A${esc}cB") 'AB' 'RIS 2-byte escape stripped'
Assert-Eq (Format-SafeText "Line1`r`nLine2`0End") 'Line1??Line2?End' 'CRLF and NUL replaced with ?'

Write-Host '=== 2. Band, Channel & PHY Decoding (Boundary Tests) ===' -ForegroundColor Cyan
Assert-Eq (Get-Band 2412000) '2.4 GHz' '2412 MHz -> 2.4 GHz'
Assert-Eq (Get-Band 2484000) '2.4 GHz' '2484 MHz -> 2.4 GHz'
Assert-Eq (Get-Band 5180000) '5 GHz' '5180 MHz -> 5 GHz'
Assert-Eq (Get-Band 5924000) '5 GHz' '5924 MHz boundary -> 5 GHz'
Assert-Eq (Get-Band 5925000) '6 GHz' '5925 MHz boundary -> 6 GHz'
Assert-Eq (Get-Band 6115000) '6 GHz' '6115 MHz -> 6 GHz'
Assert-Eq (Get-Band 60480000) '60 GHz' '60480 MHz -> 60 GHz'
Assert-True ((Get-Band 900000) -like '*GHz (frequency)*') '900 MHz fallback'

Assert-Eq (Get-WifiChannel 0) $null '0 kHz -> null channel'
Assert-Eq (Get-WifiChannel 2412000) 1 '2412 MHz -> Ch 1'
Assert-Eq (Get-WifiChannel 2437000) 6 '2437 MHz -> Ch 6'
Assert-Eq (Get-WifiChannel 2484000) 14 '2484 MHz -> Ch 14'
Assert-Eq (Get-WifiChannel 5180000) 36 '5180 MHz -> Ch 36'
Assert-Eq (Get-WifiChannel 5745000) 149 '5745 MHz -> Ch 149'
Assert-Eq (Get-WifiChannel 5935000) 2 '5935 MHz -> 6 GHz Ch 2'
Assert-Eq (Get-WifiChannel 5955000) 1 '5955 MHz -> 6 GHz Ch 1'
Assert-Eq (Get-WifiChannel 6115000) 33 '6115 MHz -> 6 GHz Ch 33'
Assert-Eq (Get-WifiChannel 58320000) 1 '58320 MHz -> 60 GHz Ch 1'
Assert-Eq (Get-WifiChannel 60480000) 2 '60480 MHz -> 60 GHz Ch 2'
Assert-Eq (Get-WifiChannel 999999999) $null 'Out-of-range freq -> null channel'

Assert-Eq (Get-PhyLabel 7 '5 GHz') 'Wi-Fi 4' 'PHY 7 -> Wi-Fi 4'
Assert-Eq (Get-PhyLabel 8 '5 GHz') 'Wi-Fi 5' 'PHY 8 -> Wi-Fi 5'
Assert-Eq (Get-PhyLabel 10 '5 GHz') 'Wi-Fi 6' 'PHY 10 on 5 GHz -> Wi-Fi 6'
Assert-Eq (Get-PhyLabel 10 '6 GHz') 'Wi-Fi 6E' 'PHY 10 on 6 GHz -> Wi-Fi 6E'
Assert-Eq (Get-PhyLabel 11 '6 GHz') 'Wi-Fi 7' 'PHY 11 -> Wi-Fi 7'
Assert-Eq (Get-PhyLabel 99 '5 GHz') '' 'Unknown PHY -> empty'

Assert-Eq (Resolve-BandName '2.4') '2.4 GHz' 'Resolve 2.4'
Assert-Eq (Resolve-BandName '2,4ghz') '2.4 GHz' 'Resolve 2,4ghz'
Assert-Eq (Resolve-BandName ' 5 GHz ') '5 GHz' 'Resolve 5 GHz'
Assert-Eq (Resolve-BandName '6') '6 GHz' 'Resolve 6'
Assert-Eq (Resolve-BandName '60ghz') '60 GHz' 'Resolve 60ghz'

Write-Host '=== 3. Auto-Best Band & AP Ranker ===' -ForegroundColor Cyan
$mockAps = @(
    [pscustomobject]@{ Bssid = 'AA:00:00:00:00:24'; Frequency = 2437000; Quality = 95 },
    [pscustomobject]@{ Bssid = 'AA:00:00:00:00:50'; Frequency = 5180000; Quality = 75 },
    [pscustomobject]@{ Bssid = 'AA:00:00:00:00:60'; Frequency = 6115000; Quality = 60 }
)
Assert-Eq (Select-BestBandAp $mockAps 55).Bssid 'AA:00:00:00:00:60' 'Prefers 6 GHz when >= MinSignal 55'
Assert-Eq (Select-BestBandAp $mockAps 70).Bssid 'AA:00:00:00:00:50' 'Falls back to 5 GHz when 6 GHz < MinSignal 70'
Assert-Eq (Select-BestBandAp $mockAps 99).Bssid 'AA:00:00:00:00:24' 'Falls back to strongest overall when none >= 99'
Assert-Eq (Select-BestBandAp @() 55) $null 'Empty AP list -> null'

Write-Host '=== 4. Driver Property Matching & Security Allowlist ===' -ForegroundColor Cyan
$roamProp6 = [pscustomobject]@{
    DisplayName = 'Roaming Aggressiveness'
    RegistryKeyword = 'RoamAggressiveness'
    DefaultDisplayValue = '3. Medium'
    ValidDisplayValues = @('1. Lowest', '2. Medium-Low', '3. Medium', '4. Medium-High', '5. High', '6. Highest')
    ValidRegistryValues = @('1', '2', '3', '4', '5', '6')
}
Assert-Eq (Resolve-RoamingTarget $roamProp6 'lowest').Value[0] '1' 'Roaming lowest -> 1'
Assert-Eq (Resolve-RoamingTarget $roamProp6 'low').Value[0] '2' 'Roaming low -> 2'
Assert-Eq (Resolve-RoamingTarget $roamProp6 'medium').Value[0] '3' 'Roaming medium -> 3'
Assert-Eq (Resolve-RoamingTarget $roamProp6 'high').Value[0] '4' 'Roaming high -> 4 (Medium-High)'
Assert-Eq (Resolve-RoamingTarget $roamProp6 'highest').Value[0] '6' 'Roaming highest -> 6'
Assert-Eq (Resolve-RoamingTarget $roamProp6 'default').Value[0] '3' 'Roaming default -> 3'

Assert-True (Test-AllowedBackupProperty $roamProp6) 'Roaming prop is allowlisted'
$evilProp = [pscustomobject]@{ DisplayName = 'Network Address'; RegistryKeyword = 'NetworkAddress' }
Assert-True (-not (Test-AllowedBackupProperty $evilProp)) 'Unrelated MAC NetworkAddress prop REJECTED'
$evilProp2 = [pscustomobject]@{ DisplayName = 'Wake on Magic Packet'; RegistryKeyword = 'WakeOnMagicPacket; calc.exe' }
Assert-True (-not (Test-AllowedBackupProperty $evilProp2)) 'Injection RegistryKeyword REJECTED'

Write-Host '=== 5. Presets Store & Corrupt JSON Fuzzing ===' -ForegroundColor Cyan
$tmpDir = Join-Path $env:TEMP ('wbp_test_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
try {
    $pFile = Join-Path $tmpDir 'presets.json'
    $advSsid = "O'Connor & <script>$(whoami)</script>"
    $map = @{
        $advSsid = [pscustomobject]@{ Ssid = $advSsid; Band = '5 GHz'; Mode = 'BssidOnly'; Updated = '2026-01-01T00:00:00Z' }
    }
    Write-Presets $map $pFile
    $loaded = Read-Presets $pFile
    Assert-True ($loaded.ContainsKey($advSsid)) 'Adversarial SSID preset roundtrips intact'
    Assert-Eq $loaded[$advSsid].Band '5 GHz' 'Preset band matches'

    # Tampered mode in JSON must be clamped to BssidOnly
    '{"version":1,"presets":{"Tampered":{"band":"5","mode":"AdminBypass"}}}' | Set-Content -LiteralPath $pFile -Encoding UTF8
    $clamped = Read-Presets $pFile
    Assert-Eq $clamped['Tampered'].Mode 'BssidOnly' 'Tampered preset mode clamped to BssidOnly'
    Assert-Eq $clamped['Tampered'].Band '5 GHz' 'Preset band normalized on read'

    # Corrupt JSON must not crash
    '{not valid json!!!' | Set-Content -LiteralPath $pFile -Encoding UTF8
    $corrupt = Read-Presets $pFile 3>$null
    Assert-Eq $corrupt.Count 0 'Corrupt presets JSON handled gracefully'

    # Tampered unrecognized band with ESC sequence must be dropped by allowlist
    @{ version = 1; presets = @{ Evil = @{ band = "${esc}]0;PWN${bel}999GHz"; mode = 'BssidOnly' } } } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $pFile -Encoding UTF8
    $dropped = Read-Presets $pFile
    Assert-Eq $dropped.Count 0 'Unallowlisted band in presets.json rejected'

    # Launcher metacharacter injection & leading-dash SSID via start.cmd
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $markerFile = Join-Path $tmpDir 'pwn_marker.txt'
    $prevLocalAppData = $env:LOCALAPPDATA
    $prevEap2 = $ErrorActionPreference
    $env:LOCALAPPDATA = $tmpDir
    $ErrorActionPreference = 'Continue'
    try {
        cmd.exe /d /c "`"$repoRoot\start.cmd`" --list-presets --ssid `"x&echo PWNED>$markerFile`"" >$null 2>&1
        Assert-True (-not (Test-Path -LiteralPath $markerFile)) 'start.cmd prevents batch metacharacter injection (CWE-78)'

        cmd.exe /d /c "`"$repoRoot\start.cmd`" -SavePreset -Ssid `"-DashGuest`" -Band `"5 GHz`"" >$null 2>&1
        Assert-Eq $LASTEXITCODE 0 'start.cmd accepts leading-dash -Ssid "-DashGuest"'

        cmd.exe /d /c "`"$repoRoot\start.cmd`" --save-preset --ssid=EqGuest --band=5" >$null 2>&1
        Assert-Eq $LASTEXITCODE 0 'start.cmd accepts --flag=value syntax'

        cmd.exe /d /c "`"$repoRoot\start.cmd`" --save-preset --ssid=BadBand --band=999GHz" >$null 2>&1
        Assert-True ($LASTEXITCODE -ne 0) 'start.cmd rejects invalid --band in --save-preset'

        $verOut = (cmd.exe /d /c "`"$repoRoot\start.cmd`" --version" 2>&1 | Out-String).Trim()
        Assert-True ($LASTEXITCODE -eq 0 -and $verOut -match 'wi-fi_delector v1\.0\.0 \(Windows\)') 'start.cmd --version outputs version string'
    } finally {
        $ErrorActionPreference = $prevEap2
        $env:LOCALAPPDATA = $prevLocalAppData
    }
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host '=== 6. RBAC & CLI Validation Penetration Tests ===' -ForegroundColor Cyan
Assert-Throws { Assert-Admin $false 'DOMAIN\user' '-Restore' } 'Access denied:' 'Assert-Admin blocks standard user'
Assert-Throws { Assert-Admin $false 'DOMAIN\user' '-Roaming medium' } 'Access denied:' 'Assert-Admin blocks roaming for standard user'

# Verify P/Invoke DLL search-order hijacking protection (CWE-427) & .lnk PII scrubbing (CWE-200)
$rawPs = Get-Content -LiteralPath $scriptPath -Raw
Assert-True ($rawPs -match 'DefaultDllImportSearchPaths\(DllImportSearchPath\.System32\)') 'P/Invoke pins DllImportSearchPath.System32 (CWE-427)'
$lnkFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'wi-fi_delector.lnk'
$lnkRaw = [System.IO.File]::ReadAllBytes($lnkFile)
Assert-True (-not ([System.Text.Encoding]::Unicode.GetString($lnkRaw) -match 'S-1-5-21-')) '.lnk contains no personal Windows SID (CWE-200)'

Write-Host '=== 7. Memory Overflow & Minimal-Dependency Resource Tests ===' -ForegroundColor Cyan
# 7a. Lazy C# compilation: -LibraryMode must NOT compile WifiPicker.NativeV7 until Initialize-NativeWlan is called
Assert-Eq ('WifiPicker.NativeV9' -as [type]) $null 'Lazy load: NativeV9 not compiled when not needed'
Assert-True ($rawPs -notmatch 'System\.Core\.dll') 'Minimal deps: unused System.Core.dll removed'

Initialize-NativeWlan
$nativeType = ('WifiPicker.NativeV9' -as [type])
Assert-True ($null -ne $nativeType) 'Initialize-NativeWlan compiles NativeV9 on demand'

# 7b. Unmanaged SafeOffset 64-bit checked arithmetic (blocks null pointer, negative offset, and int64 overflow)
$safeOffsetMethod = $nativeType.GetMethod('SafeOffset', [Reflection.BindingFlags]'NonPublic,Static')
Assert-Throws {
    try { $null = $safeOffsetMethod.Invoke($null, @([IntPtr]::Zero, [long]8)) } catch { throw $_.Exception.InnerException }
} 'byteOffset' 'SafeOffset rejects IntPtr.Zero'
Assert-Throws {
    try { $null = $safeOffsetMethod.Invoke($null, @([IntPtr]::new(100), [long]-4)) } catch { throw $_.Exception.InnerException }
} 'byteOffset' 'SafeOffset rejects negative offset'
Assert-Throws {
    try { $null = $safeOffsetMethod.Invoke($null, @([IntPtr]::new([long]::MaxValue - 2), [long]16)) } catch { throw $_.Exception.InnerException }
} 'overflow' 'SafeOffset checked arithmetic blocks pointer overflow'

# 7c. XML Billion-Laughs DTD bomb & >64 KB XML ceiling
$loadXmlMethod = $nativeType.GetMethod('LoadSafeXml', [Reflection.BindingFlags]'NonPublic,Static')
$billionLaughs = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><WLANProfile>&lol2;</WLANProfile>'
$ptrBomb = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($billionLaughs)
try {
    Assert-Throws {
        try { $null = $loadXmlMethod.Invoke($null, @($ptrBomb)) } catch { throw $_.Exception.InnerException }
    } 'DTD' 'LoadSafeXml blocks DTD / Billion-Laughs XML memory bomb'
} finally {
    [Runtime.InteropServices.Marshal]::FreeHGlobal($ptrBomb)
}

$oversizedXml = '<WLANProfile>' + ('A' * 70000) + '</WLANProfile>'
$ptrBig = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($oversizedXml)
try {
    $resBig = $loadXmlMethod.Invoke($null, @($ptrBig))
    Assert-Eq $resBig $null 'LoadSafeXml rejects >64 KB XML before parsing'
} finally {
    [Runtime.InteropServices.Marshal]::FreeHGlobal($ptrBig)
}

# 7d. 1 MB file-size ceiling & 2048-preset count ceiling
$memTmp = Join-Path $env:TEMP ('wbp_mem_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $memTmp | Out-Null
try {
    $bigFile = Join-Path $memTmp 'huge_presets.json'
    $fs = [System.IO.File]::OpenWrite($bigFile)
    $fs.SetLength(2097152) # 2 MB sparse/allocated file (> 1 MB cap)
    $fs.Close()
    Assert-Throws { Read-BoundedText $bigFile 1048576 } 'memory safety limit' 'Read-BoundedText rejects >1 MB file before reading'
    $ignored = Read-Presets $bigFile 3>$null
    Assert-Eq $ignored.Count 0 'Read-Presets safely ignores >1 MB file without OOM'

    $tooMany = @{}
    for ($i = 0; $i -lt 2050; $i++) {
        $tooMany["S_$i"] = [pscustomobject]@{ Ssid = "S_$i"; Band = '5 GHz'; Mode = 'BssidOnly'; Updated = '' }
    }
    $outP = Join-Path $memTmp 'too_many.json'
    Assert-Throws { Write-Presets $tooMany $outP } 'exceeds maximum limit' 'Write-Presets enforces 2048-entry cap'
} finally {
    Remove-Item -LiteralPath $memTmp -Recurse -Force -ErrorAction SilentlyContinue
}

function Invoke-ScriptSubprocess([string[]]$ScriptArgs) {
    $psExe = (Get-Process -Id $PID).Path
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $combined = (& $psExe -NoProfile -ExecutionPolicy Bypass -File $scriptPath @ScriptArgs 2>&1 | Out-String)
        $code = $LASTEXITCODE
        return [pscustomobject]@{ ExitCode = $code; Output = $combined }
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

# Verify CLI parameter validation rejects out-of-range and injection arguments before any OS call
$invalidInvocations = @(
    @('-SsidHex', 'ZZZZ'),
    @('-SsidHex', 'ABC'),
    @('-MinSignal', '101'),
    @('-MinSignal', '-1'),
    @('-Interval', '0'),
    @('-Count', '-5'),
    @('-Roaming', 'evil_level'),
    @('-Mode', 'RootBypass')
)
foreach ($inv in $invalidInvocations) {
    $res = Invoke-ScriptSubprocess $inv
    Assert-True ($res.ExitCode -ne 0) ("CLI rejects invalid args: " + ($inv -join ' '))
}

# Verify Standard User RBAC via subprocess if current shell is non-elevated
if (-not (Test-Admin)) {
    foreach ($adminArgs in @(
        @('-Restore'),
        @('-ResetDefaults'),
        @('-Roaming', 'medium'),
        @('-Mode', 'PreferBand'),
        @('-Mode', 'BandOnly')
    )) {
        $res = Invoke-ScriptSubprocess $adminArgs
        Assert-True ($res.ExitCode -ne 0 -and $res.Output -match 'Access denied:') ("RBAC blocks standard user: " + ($adminArgs -join ' '))
    }
}

Write-Host ''
Write-Host ("Windows Test Summary: {0} passed, {1} failed" -f $script:Passed, $script:Failed) -ForegroundColor $(if ($script:Failed -eq 0) { 'Green' } else { 'Red' })
if ($script:Failed -gt 0) {
    exit 1
}
exit 0

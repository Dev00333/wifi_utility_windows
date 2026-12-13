#requires -Version 5.1
# Safe argument translator for start.cmd and start.sh (Windows target).
# Eliminates cmd.exe batch metacharacter injection (CWE-78) and flag smuggling (CWE-88).
$ErrorActionPreference = 'Stop'

$winScript = Join-Path $PSScriptRoot 'Select-WifiBand.ps1'
if (-not (Test-Path -LiteralPath $winScript)) {
    Write-Error "Windows entry point not found at '$winScript'."
    exit 1
}

$switchMap = @{
    '--scan-only'      = 'ScanOnly'
    '--status'         = 'Status'
    '--watch'          = 'Watch'
    '--doctor'         = 'Doctor'
    '--json'           = 'Json'
    '--auto-best'      = 'AutoBest'
    '--save-preset'    = 'SavePreset'
    '--apply-presets'  = 'ApplyPresets'
    '--list-presets'   = 'ListPresets'
    '--restore'        = 'Restore'
    '--reset-defaults' = 'ResetDefaults'
    '--version'        = 'Version'
    '-v'               = 'Version'
    '--library-mode'   = 'LibraryMode'
}

$valueMap = @{
    '--ssid'          = 'Ssid'
    '--ssid-hex'      = 'SsidHex'
    '--band'          = 'Band'
    '--mode'          = 'Mode'
    '--interval'      = 'Interval'
    '--count'         = 'Count'
    '--min-signal'    = 'MinSignal'
    '--roaming'       = 'Roaming'
    '--delete-preset' = 'DeletePreset'
}

$psSwitchNames = @('ScanOnly','Status','Watch','Doctor','Json','AutoBest','SavePreset','ApplyPresets','ListPresets','Restore','ResetDefaults','Version','LibraryMode')
$psValueNames  = @('Ssid','SsidHex','Band','Mode','Interval','Count','MinSignal','Roaming','DeletePreset')

function Show-Help {
    @'
Wi-Fi Band Picker (wi-fi_delector) - Windows Launcher

Usage:
  start.cmd [options]

Common flags (POSIX or PowerShell style):
  --scan-only            | -ScanOnly          Read-only Wi-Fi scan
  --status               | -Status            Show current band, channel, BSSID, rates
  --watch                | -Watch             Live signal/roaming monitor (--interval, --count)
  --doctor               | -Doctor            Read-only Wi-Fi health diagnostics
  --json                 | -Json              Machine-readable JSON output
  --auto-best            | -AutoBest          Auto-select best band/AP (--min-signal N)
  --roaming <level>      | -Roaming <level>   Set roaming aggressiveness (Admin)
  --save-preset          | -SavePreset        Save SSID band preset
  --apply-presets        | -ApplyPresets      Apply matching saved preset
  --list-presets         | -ListPresets       List saved SSID presets
  --delete-preset <ssid> | -DeletePreset      Delete a saved preset
  --ssid <name>          | -Ssid <name>       Target Wi-Fi SSID
  --ssid-hex <hex>       | -SsidHex <hex>     Target SSID in hex
  --band <band>          | -Band <band>       Target band (e.g. "5 GHz")
  --mode <mode>          | -Mode <mode>       BssidOnly | PreferBand | BandOnly
  --restore              | -Restore           Restore backed-up adapter settings (Admin)
  --reset-defaults       | -ResetDefaults     Reset band/roaming settings to defaults (Admin)
  --version              | -Version           Print version information and exit
'@ | Write-Host
}

$rawArgs = @($args)
$namedParams = @{}
$posArgs = [System.Collections.Generic.List[string]]::new()

for ($i = 0; $i -lt $rawArgs.Count; $i++) {
    $tok = [string]$rawArgs[$i]
    if ($tok -eq '--') {
        for ($j = $i + 1; $j -lt $rawArgs.Count; $j++) { $null = $posArgs.Add([string]$rawArgs[$j]) }
        break
    }
    $low = $tok.ToLowerInvariant()
    if ($low -in @('-h', '--help', '/?')) {
        Show-Help
        exit 0
    }
    if ($switchMap.ContainsKey($low)) {
        $namedParams[$switchMap[$low]] = $true
        continue
    }
    if ($valueMap.ContainsKey($low)) {
        if ($i + 1 -ge $rawArgs.Count) {
            Write-Host "Error: Option '$tok' requires a value." -ForegroundColor Red
            exit 2
        }
        $i++
        $namedParams[$valueMap[$low]] = [string]$rawArgs[$i]
        continue
    }
    # Support --option=value syntax cleanly (including values starting with '-')
    if ($tok -match '^(--[A-Za-z0-9-]+)=(.*)$') {
        $optKey = $Matches[1].ToLowerInvariant()
        $optVal = $Matches[2]
        if ($valueMap.ContainsKey($optKey)) {
            $namedParams[$valueMap[$optKey]] = $optVal
            continue
        }
        if ($switchMap.ContainsKey($optKey) -and $optVal -match '^(?i)(true|false|1|0)$') {
            $namedParams[$switchMap[$optKey]] = ($optVal -match '^(?i)(true|1)$')
            continue
        }
        Write-Host "Error: Unknown option '$optKey'." -ForegroundColor Red
        exit 2
    }
    # Support native PowerShell -Flag, -Flag:true, or -Param Value (even when Value starts with '-')
    if ($tok -match '^-([A-Za-z][A-Za-z0-9]*)(:(true|false|\$true|\$false))?$') {
        $pName = $Matches[1]
        if ($Matches[3]) {
            $namedParams[$pName] = ($Matches[3] -match 'true')
            continue
        }
        $exactSwitch = @($psSwitchNames | Where-Object { $_ -ieq $pName })
        $exactVal    = @($psValueNames  | Where-Object { $_ -ieq $pName })
        if ($exactSwitch.Count -eq 1) {
            $namedParams[$exactSwitch[0]] = $true
            continue
        }
        if ($exactVal.Count -eq 1) {
            $canon = $exactVal[0]
            if ($i + 1 -ge $rawArgs.Count) {
                Write-Host "Error: Parameter '-$canon' requires a value." -ForegroundColor Red
                exit 2
            }
            $i++
            $namedParams[$canon] = [string]$rawArgs[$i]
            continue
        }
        $matchedSwitch = @($psSwitchNames | Where-Object { $_.StartsWith($pName, [System.StringComparison]::OrdinalIgnoreCase) })
        $matchedVal    = @($psValueNames  | Where-Object { $_.StartsWith($pName, [System.StringComparison]::OrdinalIgnoreCase) })
        if ($matchedSwitch.Count -eq 1 -and $matchedVal.Count -eq 0) {
            $namedParams[$matchedSwitch[0]] = $true
            continue
        }
        if ($matchedVal.Count -eq 1 -and $matchedSwitch.Count -eq 0) {
            $canon = $matchedVal[0]
            if ($i + 1 -ge $rawArgs.Count) {
                Write-Host "Error: Parameter '-$canon' requires a value." -ForegroundColor Red
                exit 2
            }
            $i++
            $namedParams[$canon] = [string]$rawArgs[$i]
            continue
        }
        # Ambiguous or unknown PowerShell parameter: let PowerShell parameter binder reject it natively
        if ($i + 1 -lt $rawArgs.Count -and -not ([string]$rawArgs[$i + 1]).StartsWith('-')) {
            $i++
            $namedParams[$pName] = $rawArgs[$i]
        } else {
            $namedParams[$pName] = $true
        }
        continue
    }
    $null = $posArgs.Add($tok)
}

if ($posArgs.Count -gt 0) {
    & $winScript @namedParams @posArgs
} else {
    & $winScript @namedParams
}
exit $LASTEXITCODE

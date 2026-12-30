<#
Tueri Core Windows security guide: harden-and-audit.ps1

Applies what checks.json sets, then audits every check the same way the
agent's benchmark reads it, and prints one line per check. Run by the
Tueri Core agent as SYSTEM when a person presses Harden in Fleet; Tueri Core
restarts the host afterwards and runs the benchmark again.

  checks.json  Tueri Core's CIS-aligned check set for Windows. It is not the
               CIS benchmark itself and is not certified by CIS. Keep it as
               shipped: the agent's benchmark reads its own copy, so a check
               changed here is applied but still measured the shipped way.
  local.json   Your changes: checks to skip, and values to use instead.
               {"skip": ["check-id", ...], "set": {"check-id": value}}

What this script never does (and the agent holds it to):
  - It never blocks outbound traffic: the firewall's default outbound action
    is Allow, so the host always reaches Tueri Core (AI_RULES rule 18).
  - It never stops, disables or changes a Tueri Core service or task.
  - It never turns on BitLocker (the recovery key needs escrowing first), and
    never touches Remote Desktop's on/off switch or the firewall rules that
    let an administrator in.

Supported: Windows 11 (build 22000+) and Windows Server 2019 / 2022 / 2025
(build 17763+) member servers. Anything else is refused before anything
changes (exit 2).
Exit 0 = the guide ran (each check's own outcome is in the output; the score
is read from the benchmark afterwards); 1 = it could not run.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
$ScriptVersion = '1.1.0'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$policy = Get-Content -Raw -LiteralPath (Join-Path $here 'checks.json') | ConvertFrom-Json
$skip = @()
$override = @{}
$localPath = Join-Path $here 'local.json'
if (Test-Path -LiteralPath $localPath) {
    $local = Get-Content -Raw -LiteralPath $localPath | ConvertFrom-Json
    if ($local.PSObject.Properties['skip'] -and $local.skip) { $skip = @($local.skip) }
    if ($local.PSObject.Properties['set'] -and $local.set) {
        foreach ($p in $local.set.PSObject.Properties) { $override[$p.Name] = $p.Value }
    }
}

function Say([string]$state, [string]$id, [string]$text) {
    Write-Output ("{0,-12} {1,-32} {2}" -f $state, $id, $text)
}

# --- which Windows this is ---------------------------------------------------

$cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int]$cv.CurrentBuildNumber
$productType = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions').ProductType
$role = switch ($productType) {
    'WinNT' { 'workstation' }
    'ServerNT' { 'server' }
    'LanmanNT' { 'domain_controller' }
    default { '' }
}
$minWorkstation = [int]$policy.supported.workstation_min_build
$minServer = [int]$policy.supported.server_min_build
if ($role -eq 'domain_controller') {
    Write-Output 'refused: this host is a domain controller. The Windows security guide covers workstations and member servers; harden domain controllers with a guide of their own.'
    exit 2
}
if ($role -eq '') {
    Write-Output "refused: Windows did not say whether this is a workstation or a server (ProductType '$productType')."
    exit 2
}
if ($role -eq 'workstation' -and $build -lt $minWorkstation) {
    Write-Output "refused: build $build is older than Windows 11 (build $minWorkstation)."
    exit 2
}
if ($role -eq 'server' -and $build -lt $minServer) {
    Write-Output "refused: build $build is older than Windows Server 2019 (build $minServer)."
    exit 2
}
Write-Output "Tueri Core Windows security guide $($policy.version) on $($cv.ProductName) build $build ($role)."
Write-Output "Aligned with: $($policy.follows.$role). Not certified by CIS."
Write-Output ''

# --- the value a check sets --------------------------------------------------

function Has($o, [string]$name) { return $null -ne $o.PSObject.Properties[$name] }

function Target($c, [string]$id) {
    if ($override.ContainsKey($id)) { return $override[$id] }
    $k = $c.check
    if (Has $k 'set') { return $k.set }
    switch ($k.op) {
        'in' { return @($k.value)[0] }
        'range' { if (Has $k 'max') { return $k.max }; return $k.min }
        'empty' { return @() }
        default { if (Has $k 'value') { return $k.value } }
    }
    return $null
}

# checks.json names keys as HKLM\...; PowerShell's drive for it is HKLM:\.
function RegPath([string]$key) {
    if ($key -match '^HKLM\\') { return 'HKLM:\' + $key.Substring(5) }
    return 'Registry::' + $key
}

function Applies($c) {
    if ((Has $c 'apply') -and -not $c.apply) { return $false }
    return ($c.roles -eq 'both' -or $c.roles -eq $role)
}

# Rule 18, enforced here too: no value may close outbound traffic.
function Outbound-Safe($c, $value) {
    $k = $c.check
    if ($k.type -eq 'registry' -and $k.name -eq 'DefaultOutboundAction' -and [int]$value -ne 0) { return $false }
    return $true
}

$applied = 0; $skipped = 0; $failed = 0
$secpol = @{}
$audits = New-Object System.Collections.Generic.List[object]

foreach ($c in $policy.checks) {
    $id = [string]$c.id
    if (-not (Applies $c)) { continue }
    if ($skip -contains $id) { Say 'skipped' $id 'local.json skips it'; $skipped++; continue }
    $k = $c.check
    try {
        switch ($k.type) {
            'registry' {
                $value = Target $c $id
                if ($k.op -eq 'absent') {
                    $path = RegPath $k.key
                    if (Test-Path -LiteralPath $path) { Remove-ItemProperty -LiteralPath $path -Name $k.name -ErrorAction SilentlyContinue }
                    Say 'applied' $id "$($k.name) removed"; $applied++; break
                }
                if ($null -eq $value) { Say 'not applied' $id 'no value to set: set one in local.json'; $skipped++; break }
                if (-not (Outbound-Safe $c $value)) { Say 'refused' $id 'would block outbound traffic (the way to Tueri Core)'; $skipped++; break }
                $path = RegPath $k.key
                if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
                $type = switch ($k.kind) { 'dword' { 'DWord' } 'qword' { 'QWord' } 'multi' { 'MultiString' } default { 'String' } }
                if ($type -eq 'MultiString') { $value = [string[]]@($value) }
                New-ItemProperty -LiteralPath $path -Name $k.name -Value $value -PropertyType $type -Force | Out-Null
                Say 'applied' $id "$($k.name) = $(@($value) -join ',')"; $applied++
            }
            'secpol' {
                $value = Target $c $id
                if ($null -eq $value) { Say 'not applied' $id 'no value to set'; $skipped++; break }
                if (-not $secpol.ContainsKey($k.section)) { $secpol[$k.section] = [ordered]@{} }
                $secpol[$k.section][$k.key] = $value
            }
            'auditpol' {
                $audits.Add($c)
            }
            'service' {
                $svc = Get-Service -Name $k.service -ErrorAction SilentlyContinue
                if ($null -eq $svc) { Say 'ok' $id "$($k.service) is not installed"; break }
                if ($k.service -like 'TueriCore*' -or $k.service -like 'tuericore*') { Say 'refused' $id 'a Tueri Core service is never changed'; $skipped++; break }
                Set-Service -Name $k.service -StartupType Disabled
                if ($svc.Status -eq 'Running') { Stop-Service -Name $k.service -Force -ErrorAction SilentlyContinue }
                Say 'applied' $id "$($k.service) disabled"; $applied++
            }
            'fact' {
                if ($k.fact -eq 'antivirus_on') {
                    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
                    if ($null -eq $mp) { Say 'not applied' $id 'Microsoft Defender is not installed (another antivirus may be)'; $skipped++; break }
                    if ($mp.AMRunningMode -match 'Passive') { Say 'not applied' $id 'Defender runs in passive mode beside another antivirus'; $skipped++; break }
                    Set-MpPreference -DisableRealtimeMonitoring $false
                    Say 'applied' $id 'Defender real-time protection on'; $applied++
                } else {
                    Say 'reported' $id 'measured by the benchmark, not set by the guide'
                }
            }
        }
    } catch {
        Say 'failed' $id $_.Exception.Message; $failed++
    }
}

# --- security policy (one secedit run) ---------------------------------------

if ($secpol.Count -gt 0) {
    $tmp = Join-Path $env:TEMP ("tueri-guide-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $inf = Join-Path $tmp 'guide.inf'
        $db = Join-Path $tmp 'guide.sdb'
        $lines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1')
        foreach ($section in $secpol.Keys) {
            $lines += "[$section]"
            foreach ($key in $secpol[$section].Keys) { $lines += "$key = $($secpol[$section][$key])" }
        }
        Set-Content -LiteralPath $inf -Value $lines -Encoding Unicode
        $secedit = Join-Path $env:SystemRoot 'System32\secedit.exe'
        & $secedit /configure /db $db /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit exited $LASTEXITCODE" }
        foreach ($section in $secpol.Keys) {
            foreach ($key in $secpol[$section].Keys) { Say 'applied' $key "$section = $($secpol[$section][$key])"; $applied++ }
        }
    } catch {
        Say 'failed' 'security-policy' $_.Exception.Message; $failed++
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --- audit policy -------------------------------------------------------------

$auditpol = Join-Path $env:SystemRoot 'System32\auditpol.exe'
foreach ($c in $audits) {
    $k = $c.check
    $want = if ($override.ContainsKey($c.id)) { [string]$override[$c.id] } else { [string]$k.want }
    $success = if ($want -in @('success', 'success_and_failure')) { 'enable' } else { 'disable' }
    $failure = if ($want -in @('failure', 'success_and_failure')) { 'enable' } else { 'disable' }
    # A check that asks for only one of the two never turns the other off.
    $apArgs = @("/set", "/subcategory:$($k.guid)")
    if ($want -ne 'failure') { $apArgs += "/success:$success" }
    if ($want -ne 'success') { $apArgs += "/failure:$failure" }
    & $auditpol @apArgs | Out-Null
    if ($LASTEXITCODE -eq 0) { Say 'applied' $c.id "$($k.subcategory): $want"; $applied++ }
    else { Say 'failed' $c.id "auditpol exited $LASTEXITCODE"; $failed++ }
}

Write-Output ''
Write-Output "Applied $applied, skipped $skipped, failed $failed. Tueri Core restarts the host and runs the benchmark again for the score."
exit 0

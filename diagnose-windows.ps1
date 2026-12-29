# Read-only Windows collector & Event Log diagnostics (Task 05).
# Does NOT modify permissions, group membership, ACLs, registry, or policies.
# Never prints usernames, SIDs, machine identifiers, passwords, or raw events.
$ErrorActionPreference = 'Continue'

Write-Host "=== Sentinel IDS Windows Diagnostics (read-only) ==="

$py = $null
foreach ($cand in @('.venv-agent\Scripts\python.exe', '.venv\Scripts\python.exe', '.python\python.exe')) {
    if (Test-Path $cand) {
        $py = $cand
        break
    }
}
if (-not $py) {
    $sysPy = Get-Command python -ErrorAction SilentlyContinue
    if ($sysPy) { $py = $sysPy.Source }
}

if ($py) {
    Write-Host ("Python: " + (& $py --version 2>&1))
    foreach ($pkg in @('psutil', 'httpx', 'cryptography')) {
        $ok = & $py -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('$pkg') else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  [OK] $pkg"
        } else {
            Write-Host "  [DEPENDENCY_MISSING] $pkg"
        }
    }
} else {
    Write-Host "  [DEPENDENCY_MISSING] No Python executable found"
}

$groups = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).Groups | ForEach-Object {
    try { $_.Translate([System.Security.Principal.NTAccount]).Value } catch { '' }
}
$inReaders = [bool]($groups | Where-Object { $_ -like '*Event Log Readers' })
$inAdmins = [bool]($groups | Where-Object { $_ -like '*Administrators' })
Write-Host "Group 'Event Log Readers': $inReaders"
Write-Host "Group 'Administrators': $inAdmins"

$channels = @(
    @{ Key = 'security';    Name = 'Security' },
    @{ Key = 'defender';    Name = 'Microsoft-Windows-Windows Defender/Operational' },
    @{ Key = 'system';      Name = 'System' },
    @{ Key = 'application'; Name = 'Application' }
)

$available = 0
foreach ($c in $channels) {
    $status = 'UNKNOWN_ERROR'
    try {
        $info = Get-WinEvent -ListLog $c.Name -ErrorAction Stop
        if (-not $info.IsEnabled) {
            $status = 'CHANNEL_DISABLED'
        } else {
            try {
                $null = Get-WinEvent -LogName $c.Name -MaxEvents 1 -ErrorAction Stop
                $status = 'AVAILABLE'
            } catch {
                if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                    $status = 'NO_MATCHING_EVENTS'
                } else {
                    throw
                }
            }
        }
    } catch {
        $fq = "$($_.FullyQualifiedErrorId) $($_.Exception.Message)".ToLowerInvariant()
        if ($fq -match 'unauthorizedaccess|access is denied|access denied|loginfounavailable|privilege is not held') {
            $status = 'ACCESS_DENIED'
        } elseif ($fq -match 'lognotfound|no logs found|does not exist|could not be found') {
            $status = 'CHANNEL_UNAVAILABLE'
        } elseif ($fq -match 'timeout|timed out') {
            $status = 'QUERY_TIMEOUT'
        } else {
            $status = 'UNKNOWN_ERROR'
        }
    }
    if ($status -in @('AVAILABLE', 'NO_MATCHING_EVENTS')) { $available++ }
    Write-Host ("  Channel {0,-11}: {1}" -f $c.Key, $status)
}

Write-Host ("Monitoring coverage: {0}/4 ({1}%)" -f $available, [math]::Round(($available / 4) * 100))
if ($available -lt 4) {
    Write-Host "Guidance: Partial monitoring continues on readable channels. Have an administrator review read-only access for denied channels; this script never alters permissions."
}

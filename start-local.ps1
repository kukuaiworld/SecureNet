param(
    [switch]$Background,
    [switch]$Restart,
    [int]$Port = 0,
    [int]$WaitSeconds = 45
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
Set-Location $Root

if (-not (Test-Path (Join-Path $Root '.env'))) {
    node setup.mjs
}

if ($Port -le 0) {
    $Port = 8000
    $envLine = Get-Content (Join-Path $Root '.env') | Where-Object { $_ -match '^\s*API_PORT\s*=' } | Select-Object -First 1
    if ($envLine) {
        $Port = [int](($envLine -split '=', 2)[1].Trim())
    }
}
if ($Port -lt 1 -or $Port -gt 65535) {
    throw "Invalid port: $Port"
}

$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path $Python)) {
    throw "Virtual environment missing at $Python. Create .venv and install backend/requirements.txt and backend/requirements-agent.txt first."
}

& $Python -c "import fastapi, uvicorn, sqlalchemy, sklearn, httpx, psutil, pwdlib, cryptography" | Out-Null

function Get-SentinelProcesses {
    $rootPattern = [regex]::Escape($Root)
    $allPy = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue)
    $rootPids = @($allPy | Where-Object {
        $_.ExecutablePath -and $_.ExecutablePath -match $rootPattern -and
        $_.CommandLine -match '(^|[\s"\\/])local\.py([\s"]|$)'
    } | Select-Object -ExpandProperty ProcessId)
    $allPy | Where-Object {
        $_.CommandLine -match '(^|[\s"\\/])local\.py([\s"]|$)' -and
        (($_.ExecutablePath -and $_.ExecutablePath -match $rootPattern) -or ($_.ParentProcessId -in $rootPids))
    }
}

$existing = @(Get-SentinelProcesses)
if ($Restart -and $existing.Count -gt 0) {
    $ids = $existing | Select-Object -ExpandProperty ProcessId
    Write-Output "Stopping Sentinel local.py process IDs: $($ids -join ', ')"
    foreach ($proc in $existing) {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
}

$listener = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue | Select-Object -First 1
if ($listener) {
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)" -ErrorAction SilentlyContinue
    throw "Port $Port is already in use by PID $($listener.OwningProcess) ($($owner.CommandLine)). Use -Restart only for this repo's local.py process."
}

$versionFile = Join-Path $Root 'dist\version.json'
$needsBuild = -not (Test-Path $versionFile) -or -not (Test-Path (Join-Path $Root 'dist\app.js')) -or -not (Test-Path (Join-Path $Root 'dist\index.html'))
if (-not $needsBuild) {
    $builtAt = (Get-Item $versionFile).LastWriteTimeUtc
    $sources = @(Get-Item (Join-Path $Root 'package.json')) + @(Get-ChildItem (Join-Path $Root 'web') -File)
    if ($sources | Where-Object { $_.LastWriteTimeUtc -gt $builtAt }) {
        $needsBuild = $true
    }
}
if ($needsBuild) {
    Write-Output "Building frontend bundle..."
    npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
}

$env:API_PORT = "$Port"
if ($Background) {
    $outLog = Join-Path $Root 'local-server.out.log'
    $errLog = Join-Path $Root 'local-server.err.log'
    $proc = Start-Process -FilePath $Python -ArgumentList 'backend/local.py' -WorkingDirectory $Root `
        -RedirectStandardOutput $outLog -RedirectStandardError $errLog -WindowStyle Hidden -PassThru
    Write-Output "Started Sentinel IDS local.py (PID $($proc.Id)) on http://127.0.0.1:$Port"
    & $Python (Join-Path $Root 'backend/verify_runtime.py') --url "http://127.0.0.1:$Port" --wait $WaitSeconds
    if ($LASTEXITCODE -ne 0) {
        throw "Runtime verification failed after startup. Check $errLog"
    }
} else {
    Write-Output "Starting Sentinel IDS local.py in foreground on http://127.0.0.1:$Port (Ctrl+C to stop)"
    & $Python (Join-Path $Root 'backend/local.py')
}

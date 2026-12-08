#requires -Version 5.1
<#
.SYNOPSIS
  Start LatticeZero for local development: hybrid-TLS lab, API and web UI.

.DESCRIPTION
  First run creates .venv (Python 3.12) and installs apps/api/requirements-dev.txt, and runs
  `npm ci` in apps/web. Then it starts:
    - TLS lab   127.0.0.1:8441-8443   (services/tls-lab/lab.py, needs OpenSSL >= 3.5)
    - API       http://127.0.0.1:8000 (FastAPI, docs at /api/docs)
    - Web       http://localhost:3000 (Next.js dev server)
  Press Ctrl+C to stop everything.

.PARAMETER NoLab
  Do not start the TLS lab (the Hybrid TLS lab page will report the endpoints as unavailable).
#>
param([switch]$NoLab)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$py = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) {
  Write-Host '[dev] Creating .venv and installing API dependencies...'
  if (Get-Command py -ErrorAction SilentlyContinue) { py -3.12 -m venv .venv } else { python -m venv .venv }
  if (-not $?) { throw 'Could not create .venv: Python 3.12 is required.' }
  & $py -m pip install -r apps/api/requirements-dev.txt
  if (-not $?) { throw 'pip install failed.' }
}
if (-not (Test-Path (Join-Path $root 'apps\web\node_modules'))) {
  Write-Host '[dev] Installing web dependencies (npm ci)...'
  npm --prefix apps/web ci --no-audit --no-fund
  if (-not $?) { throw 'npm ci failed.' }
}

$procs = @()
function Stop-Stack {
  foreach ($p in $script:procs) {
    if ($p -and -not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F *> $null }
  }
}

try {
  if (-not $NoLab) {
    Write-Host '[dev] Starting TLS lab on 127.0.0.1:8441-8443...'
    $procs += Start-Process -FilePath $py -ArgumentList 'services/tls-lab/lab.py' -NoNewWindow -PassThru
  }

  Write-Host '[dev] Starting API on http://127.0.0.1:8000 ...'
  $procs += Start-Process -FilePath $py -NoNewWindow -PassThru -ArgumentList @(
    '-m', 'uvicorn', 'latticezero.main:app', '--app-dir', 'apps/api',
    '--host', '127.0.0.1', '--port', '8000', '--no-server-header', '--no-proxy-headers'
  )

  $healthy = $false
  for ($i = 0; $i -lt 60 -and -not $healthy; $i++) {
    Start-Sleep -Milliseconds 500
    try {
      $healthy = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 'http://127.0.0.1:8000/api/v1/health').StatusCode -eq 200
    } catch { $healthy = $false }
  }
  if (-not $healthy) { throw 'The API did not become healthy within 30 s. See the output above.' }

  Write-Host '[dev] Starting web on http://localhost:3000 ...'
  $procs += Start-Process -FilePath 'npm.cmd' -ArgumentList @('--prefix', 'apps/web', 'run', 'dev') -NoNewWindow -PassThru

  Write-Host '[dev] LatticeZero is starting at http://localhost:3000 - press Ctrl+C to stop.'
  while ($true) {
    Start-Sleep -Seconds 1
    $dead = $procs | Where-Object { $_.HasExited } | Select-Object -First 1
    if ($dead) { throw "A process exited (PID $($dead.Id), code $($dead.ExitCode)). Stopping the stack." }
  }
}
finally {
  Write-Host '[dev] Stopping...'
  Stop-Stack
}

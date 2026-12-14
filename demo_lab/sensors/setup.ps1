param(
    [ValidateSet('start','status','stop','detect','export')][string]$Action = 'start',
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
& $Python (Join-Path $PSScriptRoot 'setup.py') $Action
if ($LASTEXITCODE -ne 0) { throw "Sensor action failed: $Action" }

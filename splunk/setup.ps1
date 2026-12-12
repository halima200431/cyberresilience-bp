[CmdletBinding()]
param(
    [switch]$AcceptLicense,
    [switch]$UpdateDashboards,
    [switch]$SkipSmoke,
    [string]$Python = 'python'
)
$ErrorActionPreference = 'Stop'
if (-not $AcceptLicense) {
    throw 'Read https://www.splunk.com/en_us/legal.html and rerun with -AcceptLicense if you agree.'
}
$argsList = @((Join-Path $PSScriptRoot 'setup_local.py'), '--accept-license')
if ($UpdateDashboards) { $argsList += '--update-dashboards' }
if ($SkipSmoke) { $argsList += '--skip-smoke' }
& $Python @argsList
if ($LASTEXITCODE -ne 0) { throw 'Splunk setup incomplete. See diagnostic above; do not delete volumes.' }

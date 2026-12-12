param(
    [string]$DatasetRoot = 'D:\RESILIX_AI\datasets\PROACTIVE',
    [string]$BaselineV3 = 'D:\RESILIX_AI\artifacts\proactive\20261211-220603-1b0274e9\results',
    [string]$OutputRoot = 'D:\RESILIX_AI\artifacts\proactive_v7'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
foreach ($path in @($DatasetRoot,$BaselineV3)) {
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw "Missing directory: $path" }
}
$python = Get-Command python -ErrorAction SilentlyContinue
$prefix = @()
if (-not $python) { $python = Get-Command py -ErrorAction SilentlyContinue; $prefix = @('-3') }
if (-not $python) { throw 'Python 3.11-3.13 64-bit required.' }
$exe = $python.Source
& $exe @prefix -c "import sys,struct; assert (3,11)<=sys.version_info[:2]<=(3,13) and struct.calcsize('P')==8, 'Python 3.11-3.13 64-bit required'"
if ($LASTEXITCODE -ne 0) { throw 'Python version check failed.' }
$run = Join-Path $OutputRoot ((Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Force -Path $run | Out-Null
Push-Location $PSScriptRoot
try {
    Write-Host '[1/4] Isolated Python environment (CPU PyTorch)'
    $venv = Join-Path $PSScriptRoot '.venv-v7'
    $vpython = Join-Path $venv 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $vpython)) {
        & $exe @prefix -m venv $venv
        if ($LASTEXITCODE -ne 0) { throw 'Could not create venv.' }
    }
    & $vpython -m pip install --disable-pip-version-check -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Scientific dependencies failed.' }
    & $vpython -m pip install --disable-pip-version-check --index-url https://download.pytorch.org/whl/cpu 'torch==2.10.0'
    if ($LASTEXITCODE -ne 0) { throw 'CPU PyTorch installation failed.' }
    & $vpython -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed.' }
    Write-Host '[2/4] Automated tests'
    & $vpython -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; training not launched.' }
    Write-Host '[3/4] Training, scenario cross-validation and timing benchmark'
    $results = Join-Path $run 'results'
    & $vpython -u benchmark.py --root $DatasetRoot --v3 $BaselineV3 --out $results
    if ($LASTEXITCODE -ne 0) { throw "V7 failed; inspect $run" }
    Write-Host '[4/4] Archive reproducible results'
    $archive = Join-Path $run 'V7_Results.zip'
    Compress-Archive -Path (Join-Path $results '*') -DestinationPath $archive -CompressionLevel Optimal
    Write-Host "SUCCESS: $archive"
} finally { Pop-Location }

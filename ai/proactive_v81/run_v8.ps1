param(
 [string]$DatasetRoot = 'D:\RESILIX_AI\datasets\PROACTIVE',
 [string]$BaselineV3 = 'D:\RESILIX_AI\artifacts\proactive\20261211-220603-1b0274e9\results',
 [string]$LDS = 'D:\RESILIX_AI\datasets\AIT_LDS_V1_1\AIT-LDS-v1_1.zip',
 [string]$OutputRoot = 'D:\RESILIX_AI\artifacts\proactive_v8',
 [ValidateSet('both','network','web')][string]$Branch = 'both'
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$exe=(Get-Command python -ErrorAction Stop).Source
if ($Branch -ne 'web') { foreach ($p in @($DatasetRoot,$BaselineV3)) { if (-not (Test-Path -LiteralPath $p -PathType Container)) { throw "Missing directory: $p" } } }
if ($Branch -ne 'network' -and -not (Test-Path -LiteralPath $LDS -PathType Leaf)) { throw "Missing dataset: $LDS" }
$run=Join-Path $OutputRoot ((Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Force -Path $run | Out-Null
Push-Location $PSScriptRoot
try {
 Write-Host '[1/4] Check Python dependencies (reuse V7 CPU environment if available)'
 $old=Join-Path (Split-Path $PSScriptRoot -Parent) 'proactive_ait_v7\.venv-v7\Scripts\python.exe'
 if (Test-Path -LiteralPath $old) { $exe=$old }
 & $exe -c "import numpy,sklearn,torch,joblib,threadpoolctl; assert sklearn.__version__=='1.8.0' and numpy.__version__=='2.3.5' and torch.__version__.split('+')[0]=='2.10.0'"
 if ($LASTEXITCODE -ne 0) {
   $venv=Join-Path $PSScriptRoot '.venv-v8'; $vp=Join-Path $venv 'Scripts\python.exe'
   if (-not (Test-Path -LiteralPath $vp)) { & $exe -m venv $venv; if ($LASTEXITCODE -ne 0) { throw 'venv creation failed' } }
   $exe=$vp
   & $exe -m pip install --disable-pip-version-check -r requirements.txt
   if ($LASTEXITCODE -ne 0) { throw 'Dependencies failed' }
   & $exe -m pip install --disable-pip-version-check --index-url https://download.pytorch.org/whl/cpu 'torch==2.10.0'
   if ($LASTEXITCODE -ne 0) { throw 'PyTorch failed' }
 }
 & $exe -m pip check
 if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed' }
 Write-Host '[2/4] Automated tests'
 & $exe -m unittest discover -s tests -v
 if ($LASTEXITCODE -ne 0) { throw 'Tests failed; training blocked' }
 & $exe smoke.py
 if ($LASTEXITCODE -ne 0) { throw 'Synthetic end-to-end smoke test failed; training blocked' }
 Write-Host '[3/4] V8 preprocessing, development CV, frozen test'
 $results=Join-Path $run 'results'
 & $exe -u v8.py --root $DatasetRoot --v3 $BaselineV3 --lds $LDS --out $results --branch $Branch
 $code=$LASTEXITCODE
 Write-Host '[4/4] Archive results (including diagnostic reports on failure)'
 $zip=Join-Path $run 'V8_Results.zip'
 if (Test-Path -LiteralPath $results) { Compress-Archive -Path (Join-Path $results '*') -DestinationPath $zip -CompressionLevel Optimal; Write-Host "SEND: $zip" }
 if ($code -ne 0) { throw 'V8 failed or blocked; send result ZIP and console output' }
 Write-Host 'COMPLETE: inspect report.json for experimental target status; no operational approval.'
} finally { Pop-Location }

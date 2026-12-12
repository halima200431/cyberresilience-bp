param(
 [string]$DatasetRoot = 'D:\RESILIX_AI\datasets\PROACTIVE',
 [string]$BaselineV3 = 'D:\RESILIX_AI\artifacts\proactive\20261211-220603-1b0274e9\results',
 [string]$OutputRoot = 'D:\RESILIX_AI\artifacts\proactive_v81'
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
foreach ($p in @($DatasetRoot,$BaselineV3)) { if (-not (Test-Path -LiteralPath $p -PathType Container)) { throw "Missing directory: $p" } }
$exe=(Get-Command python -ErrorAction Stop).Source
$parent=Split-Path $PSScriptRoot -Parent
foreach($rel in @('proactive_ait_v8\.venv-v8\Scripts\python.exe','proactive_ait_v7\.venv-v7\Scripts\python.exe')) {
 $candidate=Join-Path $parent $rel
 if(Test-Path -LiteralPath $candidate){$exe=$candidate;break}
}
$run=Join-Path $OutputRoot ((Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Force -Path $run | Out-Null
Push-Location $PSScriptRoot
try {
 Write-Host '[1/4] Verify existing Python environment'
 & $exe -c "import numpy,sklearn,torch,joblib,threadpoolctl; assert sklearn.__version__=='1.8.0' and numpy.__version__=='2.3.5' and torch.__version__.split('+')[0]=='2.10.0'"
 if($LASTEXITCODE -ne 0){throw 'Use the working V8 Python environment; no packages were changed.'}
 & $exe -m pip check
 if($LASTEXITCODE -ne 0){throw 'Dependency check failed'}
 Write-Host '[2/4] Automated tests including synthetic V8.1 end-to-end'
 & $exe -m unittest discover -s tests -v
 if($LASTEXITCODE -ne 0){throw 'Tests failed; training blocked'}
 Write-Host '[3/4] Network V8.1 training, development CV, frozen historical test'
 $results=Join-Path $run 'results'
 & $exe -u v81.py --root $DatasetRoot --v3 $BaselineV3 --out $results
 $code=$LASTEXITCODE
 Write-Host '[4/4] Archive results'
 $zip=Join-Path $run 'V81_Results.zip'
 if(Test-Path -LiteralPath $results){Compress-Archive -Path (Join-Path $results '*') -DestinationPath $zip -CompressionLevel Optimal;Write-Host "SEND: $zip"}
 if($code -ne 0){throw 'V8.1 failed or blocked; send result archive and console output'}
 Write-Host 'COMPLETE: read report.json. No independent validation or operational approval.'
}finally{Pop-Location}

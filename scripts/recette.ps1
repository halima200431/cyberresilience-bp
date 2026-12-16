[CmdletBinding()]
param([ValidateSet('Etat','Demarrer','Verifier','Tests','Rejeu','Banque','Continu','SimulationWEB','SimulationDDoS','VerifierSimulation','EvaluerSimulation','TestsExercices')][string]$Action='Etat',
      [ValidatePattern('^[a-f0-9]{32}$')][string]$RunId)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$workspace=Split-Path $root -Parent
$backend=Join-Path $workspace 'cyberresilience-bp\.venv\Scripts\python.exe'
$proactive=Join-Path $workspace 'proactive_ait_v7\.venv-v7\Scripts\python.exe'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:PYTHONUTF8='1'
$env:SIMULATION_MODE='true'
$env:OPA_URL='http://127.0.0.1:8181'
$env:RESILIX_PRIORITY_ENGINE='opa-cli'
function Invoke-ResilixPython([string]$Exe,[string[]]$Arguments){
    & $Exe @Arguments
    if($LASTEXITCODE -ne 0){throw "Echec Python ($LASTEXITCODE)"}
}
Push-Location $root
try {
    foreach($exe in $backend,$proactive){
        if(-not (Test-Path -LiteralPath $exe -PathType Leaf)){throw "Python absent $exe"}
    }
    switch($Action){
        'SimulationWEB' {Invoke-ResilixPython $backend @('-m','simulation.exercise','WEB')}
        'SimulationDDoS' {Invoke-ResilixPython $backend @('-m','simulation.exercise','DDoS')}
        'VerifierSimulation' {
            $check=@('-m','simulation.transport')
            if($RunId){$check+=$RunId}
            Invoke-ResilixPython $backend $check
        }
        'EvaluerSimulation' {
            $ids=@(); if($RunId){$ids+=$RunId}
            Invoke-ResilixPython $backend (@('-m','simulation.audit')+$ids)
            Invoke-ResilixPython $backend (@('scripts/evaluation_exercices.py')+$ids)
        }
        'TestsExercices' {
            $env:RESILIX_TEST_EXERCISES='1'
            Invoke-ResilixPython $backend @('-m','pytest','-q','--tb=short','-rs','tests/test_exercises.py','tests/test_exercise_prealert.py','tests/test_surveillance_exercises.py','tests/test_live_soc.py')
        }
        'Etat' {Invoke-ResilixPython $backend @('-m','app.soc_manager','status')}
        'Demarrer' {
            Invoke-ResilixPython $backend @('-m','app.soc_manager','start','--python',$backend,'--python-v81',$proactive,'--allow-local-bank-experiment')
        }
        'Verifier' {Invoke-ResilixPython $backend @('-m','app.soc_manager','validate')}
        'Banque' {Invoke-ResilixPython $proactive @('scripts/observe_bank.py')}
        'Continu' {Invoke-ResilixPython $backend @('scripts/recette_continue.py')}
        'Rejeu' {
            Invoke-ResilixPython $proactive @('scripts/validation.py','reseau')
            Invoke-ResilixPython $backend @('scripts/validation.py','ddos')
            Invoke-ResilixPython $backend @('scripts/monday.py')
            Invoke-ResilixPython $backend @('scripts/audit_rf_conventions.py')
            Invoke-ResilixPython $backend @('scripts/soutenance.py')
        }
        'Tests' {
            $env:RESILIX_LIVE_OPA='true'
            Invoke-ResilixPython $proactive @('-m','pytest','-q','--tb=short','-o','pythonpath=ai/proactive_v81','ai/proactive_v81/tests')
            docker exec resilix-opa opa test /policies/incident_test.rego /policies/classification.rego /policies/escalation.rego /policies/business_priority.rego /policies/business_priority_test.rego
            if($LASTEXITCODE -ne 0){throw 'Echec OPA'}
            $tests=Get-ChildItem tests/test_*.py | Where-Object Name -Match '^test_(backend|bank_forward|baseline|bia|business_priority|collection|coverage|feature|grc|live|native|opa|rf_|risk_evaluation|science|soar|soc_|reporting|integration_contracts|surveillance_v81|v81_review_signal|dashboard_integration_128|publish_api_v81|exercise|surveillance_exercises)'
            Invoke-ResilixPython $backend (@('-m','pytest','-q','--tb=short','-rs')+$tests.FullName)
        }
    }
} finally {Pop-Location}

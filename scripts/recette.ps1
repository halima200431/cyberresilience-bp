[CmdletBinding()]
param([ValidateSet('Arreter','Etat','Demarrer','Verifier','Tests','Rejeu','Banque','Continu','SimulationWEB','SimulationDDoS','VerifierSimulation','EvaluerSimulation','TestsExercices')][string]$Action='Etat',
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
    $containers=@('resilix-opa','resilix-splunk','resilix-demo-lab-webapp-1','resilix-demo-lab-nginx-1','resilix-soar-n8n-1','resilix-bank-sensors-suricata-1','resilix-bank-sensors-tstat-1','resilix-bank-sensors-wazuh-1','resilix-bank-sensors-aminer-1')
    switch($Action){
        'Arreter' {
            Invoke-ResilixPython $backend @('-m','app.soc_manager','stop')
            for($i=0;$i -lt 30;$i++){
                Start-Sleep -Seconds 1
                & $backend -c "from app.soc_manager import classify,process_rows; a,b,_=classify(process_rows());exit(int(any(a.values()) or any(b.values())))"
                if(!$LASTEXITCODE){break}
            }
            if($LASTEXITCODE){throw 'Processus encore actifs. Docker conserve.'}
            [array]::Reverse($containers)
            docker stop --time 60 @containers
            if($LASTEXITCODE){throw 'Arret Docker incomplet'}
        }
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
            docker info --format '{{.ServerVersion}}' 2>$null
            if($LASTEXITCODE){docker desktop start}
            docker start @containers
            if($LASTEXITCODE){throw 'Conteneur manquant ou indisponible'}
            for($i=0;$i -lt 90;$i++){
                $health=docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' @containers
                if(!$LASTEXITCODE -and !($health | Where-Object {$_ -notin 'healthy','running'})){break}
                Start-Sleep -Seconds 2
            }
            if($i -ge 90){throw 'Dependances non disponibles'}
            if(!(Test-Path frontend/dist/index.html)){
                npm.cmd --prefix frontend ci --no-audit --no-fund
                if($LASTEXITCODE){throw 'Dependances React'}
                npm.cmd --prefix frontend run build
                if($LASTEXITCODE){throw 'Compilation React'}
            }
            Invoke-ResilixPython $backend @('-m','app.soc_manager','start','--python',$backend,'--python-v81',$proactive,'--allow-local-bank-experiment')
        }
        'Verifier' {
            Invoke-ResilixPython $backend @('-m','app.soc_manager','validate')
            (Invoke-WebRequest -Uri http://127.0.0.1:5173/studio-api/session -TimeoutSec 5).StatusCode
        }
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

param(
    [Parameter(Mandatory=$true)][string]$InputFile,
    [string]$OutputDirectory = 'docs/evidence/grc'
)
$ErrorActionPreference = 'Stop'
$rows = Get-Content -LiteralPath $InputFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($rows.Count -ne 10) { throw 'Expected exactly ten baseline responses.' }
$expected = @('P2','P2','P3','P3','P2','P2','P2','P2','P3','P1')
$attack = @('DDoS','DDoS','DDoS','WEB Reconnaissance','WEB Reconnaissance','Brute Force','SQL Injection','Ransomware','Data Leakage','Transaction Fraud')
$severity = @('critical','high','low','high','critical','high','high','critical','medium','critical')
$details = @()
$results = @(for ($i=0; $i -lt $rows.Count; $i++) {
    $row = $rows[$i]
    if ($row.context.attack_type -ne $attack[$i] -or $row.opa_decision.source_severity -ne $severity[$i]) { throw "Unexpected baseline at row $i" }
    $json = $row | ConvertTo-Json -Depth 30 -Compress
    $tempInput = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($tempInput, $json, [System.Text.UTF8Encoding]::new($false))
        $raw = opa eval --input $tempInput --data grc/policies/business_priority.rego --format raw 'data.resilix.priority.decision'
        if ($LASTEXITCODE -ne 0) { throw "OPA failed at row $i" }
    } finally {
        Remove-Item -LiteralPath $tempInput -Force
    }
    $d = ($raw -join "`n") | ConvertFrom-Json
    if ($d.status -ne 'ok' -or $d.priority -ne $expected[$i] -or $d.recommended_action -ne $row.opa_decision.recommended_action -or $d.escalation_required -ne $row.opa_decision.escalation_required -or $d.execution_allowed -ne $false -or $d.human_approval_required -ne $true) { throw "Unexpected priority or unsafe result at row $i" }
    $details += $d
    [PSCustomObject]@{
        Attaque = $row.context.attack_type
        Severite = $row.opa_decision.source_severity
        Score = $d.risk_score
        BIA = $d.business_criticality
        RTO = $d.rto_minutes
        RPO = $d.rpo_minutes
        Decision = $d.recommended_action
        Priorite = $d.priority
        Escalade = $d.escalation_required
        Execution = $d.execution_allowed
    }
})
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
$results | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
$results | Export-Csv (Join-Path $OutputDirectory 'business-priority-comparison.csv') -NoTypeInformation -Encoding UTF8
ConvertTo-Json -InputObject @($details) -Depth 20 | Set-Content (Join-Path $OutputDirectory 'business-priority-decisions.json') -Encoding UTF8
Write-Host '10/10 baseline comparisons passed; legacy escalation unchanged.'

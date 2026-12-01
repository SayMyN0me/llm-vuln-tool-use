param([switch]$ResumeAfterMainAudit)
$ErrorActionPreference = 'Stop'
$followRoot = $PSScriptRoot
$followBase = Join-Path $followRoot 'results\static_utility_main_2026_11_07'
$followPython = 'python'
$followStatus = Join-Path $followBase 'followthrough_status.json'
Set-Location -LiteralPath $followRoot
function Set-StudyStage([string]$Stage, [string]$State='running') {
    @{pid=$PID; stage=$Stage; status=$State; updatedUtc=[DateTime]::UtcNow.ToString('o')} |
      ConvertTo-Json | Set-Content -LiteralPath $followStatus -Encoding UTF8
    Write-Output ("STAGE " + $Stage + " " + $State)
}
function Invoke-StudyPython {
    param([Parameter(ValueFromRemainingArguments=$true)][string[]]$StudyArguments)
    & $followPython @StudyArguments
    if ($LASTEXITCODE -ne 0) { throw ('Python phase failed: ' + ($StudyArguments -join ' ')) }
}
function Wait-StudyHealth([int]$Port) {
    for ($followTry=0; $followTry -lt 90; $followTry++) {
        try {
            $followHealth = Invoke-RestMethod -Uri ('http://127.0.0.1:' + $Port + '/health') -TimeoutSec 3
            if ($followHealth.status -eq 'ok') { return }
        } catch { }
        Start-Sleep -Seconds 2
    }
    throw ('Model service did not become ready on ' + $Port)
}
try {
    Set-StudyStage 'waiting_for_all_main_branches'
    while ($true) {
        $followLatest = Get-ChildItem -LiteralPath (Join-Path $followBase 'invocations') -Filter '*.json' |
          Sort-Object Name -Descending | Select-Object -First 1
        if ($followLatest) {
            try { $followInvocation = Get-Content -LiteralPath $followLatest.FullName -Raw | ConvertFrom-Json }
            catch { Start-Sleep -Seconds 2; continue }
            if ($followInvocation.status -eq 'interrupted') { throw 'Main model collection was interrupted; inspect its logs before continuing.' }
            if ($followInvocation.status -eq 'completed' -and $followInvocation.n_units -eq 1100) { break }
        }
        Start-Sleep -Seconds 5
    }
    Set-StudyStage 'auditing_all_main_results'
    if ($ResumeAfterMainAudit) {
        $followCompletedAudit = Get-Content -LiteralPath (Join-Path $followBase 'analysis\summary.json') -Raw | ConvertFrom-Json
        if (-not $followCompletedAudit.complete -or -not $followCompletedAudit.integrity.all_pass) { throw 'Cannot resume without an already completed and passing main audit.' }
        Write-Output 'Reusing the completed passing main audit; only service-switch code changed.'
    } else {
        Invoke-StudyPython 'analyze_static_security_utility_main.py'
    }
    & (Join-Path $followRoot 'stop_owned_static_server.ps1') -RecordPath (Join-Path $followBase 'server_process.json')
    Set-StudyStage 'extracting_same_model_pre_call_states'
    & (Join-Path $followRoot 'start_static_hidden_state_server.ps1')
    Wait-StudyHealth 18084
    Invoke-StudyPython 'extract_static_utility_hidden_states.py' '--run' '--longest-first' '--url' 'http://127.0.0.1:18084' '--server-record' (Join-Path $followBase 'server_embedding_process.json')
    & (Join-Path $followRoot 'stop_owned_static_server.ps1') -RecordPath (Join-Path $followBase 'server_embedding_process.json')
    Set-StudyStage 'training_grouped_utility_controllers'
    Invoke-StudyPython 'train_static_utility_controllers.py' 'train'
    Set-StudyStage 'measuring_isolated_cold_source_costs'
    & (Join-Path $followRoot 'start_static_cost_server.ps1')
    Wait-StudyHealth 18085
    Invoke-StudyPython 'static_utility_cost_control.py' '--run' '--url' 'http://127.0.0.1:18085' '--server-record' (Join-Path $followBase 'cost_control\server_process.json')
    Set-StudyStage 'testing_declaration_sensitivity'
    Invoke-StudyPython 'run_static_declaration_control.py' 'run' '--url' 'http://127.0.0.1:18085' '--server-record' (Join-Path $followBase 'cost_control\server_process.json')
    & (Join-Path $followRoot 'stop_owned_static_server.ps1') -RecordPath (Join-Path $followBase 'cost_control\server_process.json')
    Set-StudyStage 'rendering_verified_results'
    Invoke-StudyPython 'analyze_static_security_utility_main.py'
    Invoke-StudyPython 'plot_static_utility_experiment.py' '--results' '--controllers'
    Set-StudyStage 'ready_for_final_review' 'completed'
} catch {
    @{pid=$PID; status='error'; updatedUtc=[DateTime]::UtcNow.ToString('o'); error=$_.Exception.Message} |
      ConvertTo-Json | Set-Content -LiteralPath $followStatus -Encoding UTF8
    throw
}

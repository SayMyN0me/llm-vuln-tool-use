param([ValidateSet('generation','embedding')][string]$Mode='generation')
$ErrorActionPreference='Stop'
$studyOut=Join-Path $PSScriptRoot 'results\dynamic_budget_2026_11_09'
$studyRecordName=if($Mode -eq 'embedding'){'server_embedding_process.json'}else{'server_process.json'}
$studyRecordPath=Join-Path $studyOut $studyRecordName
$studyRecord=Get-Content -LiteralPath $studyRecordPath -Raw | ConvertFrom-Json
$studyProcess=Get-Process -Id $studyRecord.pid -ErrorAction SilentlyContinue
$studyStatus='already_exited'
if($studyProcess){
    $studyExpected=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'tools\llama-b11756\llama-server.exe')).Path
    $studyStart=([DateTimeOffset]$studyRecord.startedUtc).UtcDateTime
    if($studyProcess.Path -ne $studyExpected -or [Math]::Abs(($studyProcess.StartTime.ToUniversalTime()-$studyStart).TotalSeconds) -gt 10){
        throw 'Recorded process identity no longer matches this study; no process was stopped.'
    }
    Stop-Process -Id $studyProcess.Id
    if(-not $studyProcess.WaitForExit(5000)){
        throw 'Owned study process has not exited; no stopped status was recorded.'
    }
    $studyStatus='stopped_owned_process'
}
@{mode=$Mode;pid=$studyRecord.pid;status=$studyStatus;utc=[DateTime]::UtcNow.ToString('o')} |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $studyOut "server_${Mode}_stopped.json") -Encoding UTF8
Write-Output "$Mode server: $studyStatus"

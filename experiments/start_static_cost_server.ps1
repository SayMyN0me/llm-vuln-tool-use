$ErrorActionPreference = 'Stop'
$costRoot = $PSScriptRoot
$costMain = Join-Path $costRoot 'results\static_utility_main_2026_11_07'
$costOut = Join-Path $costMain 'cost_control'
$costSelection = Join-Path $costOut 'selection.json'
if (-not (Test-Path -LiteralPath $costSelection)) { throw 'Freeze the cost-only subset before starting this server.' }
foreach ($costOtherRecord in @('server_process.json','server_embedding_process.json')) {
    $costOtherPath = Join-Path $costMain $costOtherRecord
    if (Test-Path -LiteralPath $costOtherPath) {
        $costOther = Get-Content -LiteralPath $costOtherPath -Raw | ConvertFrom-Json
        if (Get-Process -Id $costOther.pid -ErrorAction SilentlyContinue) {
            throw ('A recorded generation/embedding process is still alive: ' + $costOtherRecord + '. Finish and stop it explicitly before cost calibration.')
        }
    }
}
foreach ($costOtherPort in @(18082,18084,18085)) {
    $costListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $costOtherPort)
    try { $costListener.Start() } finally { $costListener.Stop() }
}
$costRuntime = Join-Path $costRoot 'tools\llama-b11756'
$costExe = (Resolve-Path -LiteralPath (Join-Path $costRuntime 'llama-server.exe')).Path
$costModel = (Resolve-Path -LiteralPath (Join-Path $costRoot 'models\qwen2.5-coder-7b-instruct-q4_k_m\qwen2.5-coder-7b-instruct-q4_k_m.gguf')).Path
$costArgs = @('-m',('"' + $costModel + '"'),'--alias','qwen2.5-coder-7b-instruct-q4_k_m',
 '-ngl','99','-c','32768','-np','1','--fit','off',
 '--host','127.0.0.1','--port','18085','--no-webui','--flash-attn','on','--seed','1701','-t','8')
$costStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$costProcess = Start-Process -FilePath $costExe -ArgumentList $costArgs -WorkingDirectory $costRuntime `
 -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $costOut "server-$costStamp.stdout.log") `
 -RedirectStandardError (Join-Path $costOut "server-$costStamp.stderr.log")
@{pid=$costProcess.Id;exe=$costExe;startedUtc=[DateTime]::UtcNow.ToString('o');args=$costArgs;port=18085;
  slots=1;perSequenceContextLimit=32768;model_path=$costModel;
  purpose='Supplemental independent source-KV-cold A+B versus D request-cost calibration; no efficacy scoring'} |
 ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $costOut 'server_process.json') -Encoding UTF8
Write-Output "Started isolated single-slot cost server PID $($costProcess.Id) on 18085."

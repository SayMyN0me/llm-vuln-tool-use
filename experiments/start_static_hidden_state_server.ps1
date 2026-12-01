$ErrorActionPreference = 'Stop'
$stateRoot = $PSScriptRoot
$stateOut = Join-Path $stateRoot 'results\static_utility_main_2026_11_07'
$stateRuntime = Join-Path $stateRoot 'tools\llama-b11756'
$stateModel = (Resolve-Path -LiteralPath (Join-Path $stateRoot 'models\qwen2.5-coder-7b-instruct-q4_k_m\qwen2.5-coder-7b-instruct-q4_k_m.gguf')).Path
$stateGenerationRecord = Join-Path $stateOut 'server_process.json'
if (Test-Path -LiteralPath $stateGenerationRecord) {
    $stateGenerationInfo = Get-Content -LiteralPath $stateGenerationRecord -Raw | ConvertFrom-Json
    if (Get-Process -Id $stateGenerationInfo.pid -ErrorAction SilentlyContinue) {
        throw 'Finish collection and stop the recorded generation process before starting GPU state extraction.'
    }
}
$stateListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 18084)
try { $stateListener.Start() } finally { $stateListener.Stop() }
$stateArgs = @('-m',('"' + $stateModel + '"'),'--alias','qwen2.5-coder-7b-instruct-q4_k_m',
 '-ngl','99','-c','32768','-np','1','-b','32768','-ub','512',
 '--embedding','--pooling','last','--embd-normalize','-1',
 '--host','127.0.0.1','--port','18084','--no-webui','--flash-attn','on','-t','8')
$stateStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$stateProcess = Start-Process -FilePath (Join-Path $stateRuntime 'llama-server.exe') -ArgumentList $stateArgs `
 -WorkingDirectory $stateRuntime -WindowStyle Hidden -PassThru `
 -RedirectStandardOutput (Join-Path $stateOut "embedding-server-$stateStamp.stdout.log") `
 -RedirectStandardError (Join-Path $stateOut "embedding-server-$stateStamp.stderr.log")
@{pid=$stateProcess.Id; startedUtc=[DateTime]::UtcNow.ToString('o'); args=$stateArgs; port=18084;
  purpose='Same-model final output_norm last input token; separate measured forward pass'} |
 ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $stateOut 'server_embedding_process.json') -Encoding UTF8
Write-Output "Started GPU hidden-state server PID $($stateProcess.Id)"

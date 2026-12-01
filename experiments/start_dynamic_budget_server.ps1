param([switch]$Embedding)
$ErrorActionPreference = 'Stop'
$studyRoot = $PSScriptRoot
$studyOut = Join-Path $studyRoot 'results\dynamic_budget_2026_11_09'
$studyRuntime = Join-Path $studyRoot 'tools\llama-b11756'
$studyModel = (Resolve-Path -LiteralPath (Join-Path $studyRoot 'models\qwen2.5-coder-7b-instruct-q4_k_m\qwen2.5-coder-7b-instruct-q4_k_m.gguf')).Path
New-Item -ItemType Directory -Path $studyOut -Force | Out-Null
$studyPort = if ($Embedding) { 18090 } else { 18089 }
$studyMode = if ($Embedding) { 'embedding' } else { 'generation' }
$studyListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $studyPort)
try { $studyListener.Start() } finally { $studyListener.Stop() }
$studyArgs = @('-m',('"' + $studyModel + '"'),'--alias','qwen2.5-coder-7b-instruct-q4_k_m',
    '-ngl','99','-c','32768','-np','1','-b','32768','-ub','512',
    '--host','127.0.0.1','--port',("$studyPort"),'--no-webui','--flash-attn','on','-t','8','--seed','1701')
if ($Embedding) { $studyArgs += @('--embedding','--pooling','last','--embd-normalize','-1') }
$studyStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$studyProcess = Start-Process -FilePath (Join-Path $studyRuntime 'llama-server.exe') -ArgumentList $studyArgs `
    -WorkingDirectory $studyRuntime -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $studyOut "$studyMode-server-$studyStamp.stdout.log") `
    -RedirectStandardError (Join-Path $studyOut "$studyMode-server-$studyStamp.stderr.log")
$studyRecord = if ($Embedding) { 'server_embedding_process.json' } else { 'server_process.json' }
@{pid=$studyProcess.Id; startedUtc=[DateTime]::UtcNow.ToString('o'); args=$studyArgs;
    port=$studyPort; mode=$studyMode; purpose='Dynamic budget study; one slot; no process automatically stopped'} |
    ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $studyOut $studyRecord) -Encoding UTF8
Write-Output "Started dynamic $studyMode server PID $($studyProcess.Id) on loopback port $studyPort"

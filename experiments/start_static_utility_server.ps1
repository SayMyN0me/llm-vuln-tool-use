$ErrorActionPreference = 'Stop'
$studyRoot = $PSScriptRoot
$studyOut = Join-Path $studyRoot 'results\static_utility_main_2026_11_07'
New-Item -ItemType Directory -Path $studyOut -Force | Out-Null
$studyRuntime = Join-Path $studyRoot 'tools\llama-b11756'
$studyListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 18082)
try { $studyListener.Start() } finally { $studyListener.Stop() }
$studyArgs = @('-m','../../models/qwen2.5-coder-7b-instruct-q4_k_m/qwen2.5-coder-7b-instruct-q4_k_m.gguf',
 '--alias','qwen2.5-coder-7b-instruct-q4_k_m','-ngl','99','-c','65536','-np','2',
 '--kv-unified-per-slot','32768','--host','127.0.0.1','--port','18082','--no-webui',
 '--flash-attn','on','--seed','1701','-t','8')
$studyStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$studyProcess = Start-Process -FilePath (Join-Path $studyRuntime 'llama-server.exe') -ArgumentList $studyArgs `
 -WorkingDirectory $studyRuntime -WindowStyle Hidden -PassThru `
 -RedirectStandardOutput (Join-Path $studyOut "server-$studyStamp.stdout.log") `
 -RedirectStandardError (Join-Path $studyOut "server-$studyStamp.stderr.log")
@{pid=$studyProcess.Id; startedUtc=[DateTime]::UtcNow.ToString('o'); args=$studyArgs; port=18082;
  slots=2; perSequenceContextLimit=32768; purpose='Authorized static security utility experiment'} |
 ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $studyOut 'server_process.json') -Encoding UTF8
Write-Output "Started local static-experiment server PID $($studyProcess.Id)"

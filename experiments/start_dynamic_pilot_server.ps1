$ErrorActionPreference = 'Stop'
$pilotRoot = $PSScriptRoot
$pilotOut = Join-Path $pilotRoot 'results\dynamic_component_pilot_2026_11_07'
$pilotRuntime = Join-Path $pilotRoot 'tools\llama-b11756'
$pilotPort = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 18081)
try { $pilotPort.Start() } finally { $pilotPort.Stop() }
$pilotArgs = @('-m','../../models/qwen2.5-coder-7b-instruct-q4_k_m/qwen2.5-coder-7b-instruct-q4_k_m.gguf',
 '--alias','qwen2.5-coder-7b-instruct-q4_k_m','-ngl','99','-c','32768','-np','1',
 '--host','127.0.0.1','--port','18081','--no-webui','--flash-attn','on','--seed','1701','-t','8')
$pilotStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$pilotProc = Start-Process -FilePath (Join-Path $pilotRuntime 'llama-server.exe') -ArgumentList $pilotArgs `
 -WorkingDirectory $pilotRuntime -WindowStyle Hidden -PassThru `
 -RedirectStandardOutput (Join-Path $pilotOut "server-$pilotStamp.stdout.log") `
 -RedirectStandardError (Join-Path $pilotOut "server-$pilotStamp.stderr.log")
@{pid=$pilotProc.Id; startedUtc=[DateTime]::UtcNow.ToString('o'); args=$pilotArgs; port=18081} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $pilotOut 'server_process.json') -Encoding UTF8
Write-Output "Started local loopback server PID $($pilotProc.Id)"

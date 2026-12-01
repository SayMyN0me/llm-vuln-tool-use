$ErrorActionPreference = 'Stop'
$simulationRoot = $PSScriptRoot
$simulationOut = Join-Path $simulationRoot 'results\static_simulation_budgeted_2026_11_07'
$simulationProtocol = Join-Path $simulationOut 'protocol.json'
if (-not (Test-Path -LiteralPath $simulationProtocol)) { throw 'Freeze the simulation protocol before starting the server.' }
New-Item -ItemType Directory -Path $simulationOut -Force | Out-Null
$simulationListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 18086)
try { $simulationListener.Start() } finally { $simulationListener.Stop() }
$simulationRuntime = Join-Path $simulationRoot 'tools\llama-b11756'
$simulationExe = (Resolve-Path -LiteralPath (Join-Path $simulationRuntime 'llama-server.exe')).Path
$simulationModel = (Resolve-Path -LiteralPath (Join-Path $simulationRoot 'models\qwen2.5-coder-7b-instruct-q4_k_m\qwen2.5-coder-7b-instruct-q4_k_m.gguf')).Path
$simulationArgs = @('-m','../../models/qwen2.5-coder-7b-instruct-q4_k_m/qwen2.5-coder-7b-instruct-q4_k_m.gguf','--alias','qwen2.5-coder-7b-instruct-q4_k_m',
 '-ngl','99','-c','65536','-np','2','--kv-unified-per-slot','32768',
 '--host','127.0.0.1','--port','18086','--no-webui','--flash-attn','on','--seed','1701','-t','8')
$simulationStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$simulationProcess = Start-Process -FilePath $simulationExe -ArgumentList $simulationArgs -WorkingDirectory $simulationRuntime `
 -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $simulationOut "server-$simulationStamp.stdout.log") `
 -RedirectStandardError (Join-Path $simulationOut "server-$simulationStamp.stderr.log")
@{pid=$simulationProcess.Id;exe=$simulationExe;startedUtc=[DateTime]::UtcNow.ToString('o');args=$simulationArgs;port=18086;
  slots=2;perSequenceContextLimit=32768;model_path=$simulationModel;
  purpose='Budget-matched explicit symbolic path-simulation extension of frozen static study'} |
 ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $simulationOut 'server_process.json') -Encoding UTF8
Start-Sleep -Seconds 2
if (-not (Get-Process -Id $simulationProcess.Id -ErrorAction SilentlyContinue)) {
  throw 'The static-simulation server exited during startup. Inspect its stdout/stderr logs.'
}
Write-Output "Started static-simulation server PID $($simulationProcess.Id) on 18086."

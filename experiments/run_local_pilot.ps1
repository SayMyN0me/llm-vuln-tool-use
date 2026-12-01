param(
    [string]$PythonPath = 'python'
)
$ErrorActionPreference = 'Stop'
$pilotRoot = $PSScriptRoot
$pilotRuntime = Join-Path $pilotRoot 'tools\llama-b11756'
$pilotOut = Join-Path $pilotRoot 'results\qwen_cppcheck_pilot_2026_10_20'
$pilotModel = Join-Path $pilotRoot 'models\qwen2.5-coder-7b-instruct-q4_k_m\qwen2.5-coder-7b-instruct-q4_k_m.gguf'
$pilotExecutable = Join-Path $pilotRuntime 'llama-server.exe'
if (!(Test-Path -LiteralPath $pilotModel) -or !(Test-Path -LiteralPath $pilotExecutable)) {
    throw 'Run prepare_local_pilot.py first to download and verify the local runtime and model.'
}
if (!(Test-Path -LiteralPath (Join-Path $pilotOut 'protocol.json'))) {
    & $PythonPath (Join-Path $pilotRoot 'run_local_model_pilot.py') prepare
    if ($LASTEXITCODE -ne 0) { throw 'Protocol preparation failed.' }
}
# Never attach to an unrelated service already using the port.
$pilotPort = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 18080)
try { $pilotPort.Start() }
finally { $pilotPort.Stop() }
$pilotArgs = @('-m','../../models/qwen2.5-coder-7b-instruct-q4_k_m/qwen2.5-coder-7b-instruct-q4_k_m.gguf',
    '--alias','qwen2.5-coder-7b-instruct-q4_k_m','-ngl','99','-c','8192','-np','1',
    '--host','127.0.0.1','--port','18080','--no-webui','--flash-attn','on','--seed','17','-t','8')
$pilotStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$pilotProc = Start-Process -FilePath $pilotExecutable -ArgumentList $pilotArgs `
    -WorkingDirectory $pilotRuntime -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $pilotOut "server-$pilotStamp.stdout.log") `
    -RedirectStandardError (Join-Path $pilotOut "server-$pilotStamp.stderr.log")
try {
    $pilotReady = $false
    for ($pilotAttempt = 0; $pilotAttempt -lt 45; $pilotAttempt++) {
        if ($pilotProc.HasExited) { throw 'Model server exited before it was ready. See server logs.' }
        try {
            $pilotHealth = Invoke-RestMethod -Uri 'http://127.0.0.1:18080/health' -TimeoutSec 2
            if ($pilotHealth.status -eq 'ok') { $pilotReady = $true; break }
        } catch {}
        Start-Sleep -Seconds 1
    }
    if (!$pilotReady) { throw 'Model server did not become ready.' }
    & $PythonPath (Join-Path $pilotRoot 'run_local_model_pilot.py') smoke
    if ($LASTEXITCODE -ne 0) { throw 'Format smoke test failed.' }
    & $PythonPath (Join-Path $pilotRoot 'run_local_model_pilot.py') run
    if ($LASTEXITCODE -ne 0) { throw 'Pilot failed; existing requests and results are preserved.' }
} finally {
    if (!$pilotProc.HasExited) { Stop-Process -Id $pilotProc.Id }
}

param([switch]$Preflight)
$ErrorActionPreference = 'Stop'
$runRoot = $PSScriptRoot
$runOut = Join-Path $runRoot 'results\static_simulation_budgeted_2026_11_07'
$runPython = 'python'
$runRuntime = Join-Path $runRoot 'tools\llama-b11756'
$runExe = (Resolve-Path -LiteralPath (Join-Path $runRuntime 'llama-server.exe')).Path
$runModel = (Resolve-Path -LiteralPath (Join-Path $runRoot 'models\qwen2.5-coder-7b-instruct-q4_k_m\qwen2.5-coder-7b-instruct-q4_k_m.gguf')).Path
$runListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 18086)
try { $runListener.Start() } finally { $runListener.Stop() }
$runArgs = @('-m','../../models/qwen2.5-coder-7b-instruct-q4_k_m/qwen2.5-coder-7b-instruct-q4_k_m.gguf',
 '--alias','qwen2.5-coder-7b-instruct-q4_k_m','-ngl','99','-c','65536','-np','2',
 '--kv-unified-per-slot','32768','--host','127.0.0.1','--port','18086','--no-webui',
 '--flash-attn','on','--seed','1701','-t','8')
$runStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$runStdout = Join-Path $runOut "server-$runStamp.stdout.log"
$runStderr = Join-Path $runOut "server-$runStamp.stderr.log"
$runProcess = Start-Process -FilePath $runExe -ArgumentList $runArgs -WorkingDirectory $runRuntime `
 -WindowStyle Hidden -PassThru -RedirectStandardOutput $runStdout -RedirectStandardError $runStderr
$runRecord = Join-Path $runOut 'server_process.json'
@{pid=$runProcess.Id;exe=$runExe;startedUtc=[DateTime]::UtcNow.ToString('o');args=$runArgs;port=18086;
  slots=2;perSequenceContextLimit=32768;model_path=$runModel;
  purpose='Budget-matched explicit symbolic path-simulation extension of frozen static study'} |
 ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $runRecord -Encoding UTF8
try {
    $runReady = $false
    for ($runAttempt = 0; $runAttempt -lt 120; $runAttempt++) {
        if (-not (Get-Process -Id $runProcess.Id -ErrorAction SilentlyContinue)) {
            throw 'Local model server exited during startup.'
        }
        try {
            Invoke-RestMethod -Uri 'http://127.0.0.1:18086/health' -TimeoutSec 2 | Out-Null
            $runReady = $true
            break
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $runReady) { throw 'Local model server did not become healthy within 120 seconds.' }
    if ($Preflight) {
        $runCode = "import static_simulation_budgeted as s; p=s.freeze(); settings=s.load(s.ROOT/p['main_protocol']['path'])['settings']; row=s.frozen_rows()[0]; print(s.run_case(row,s.client(s.DEFAULT_URL),settings,settings['generation'])); print(s.progress()['suites']['juliet'])"
        & $runPython -c $runCode
    } else {
        & $runPython (Join-Path $runRoot 'static_simulation_budgeted.py') run
    }
    if ($LASTEXITCODE -ne 0) { throw "Simulation runner exited with code $LASTEXITCODE." }
} finally {
    $runLive = Get-Process -Id $runProcess.Id -ErrorAction SilentlyContinue
    if ($runLive) {
        if ($runLive.Path -ne $runExe) { throw 'Server executable path changed; refusing to stop an unrelated process.' }
        Stop-Process -Id $runLive.Id -ErrorAction Stop
        $runLive.WaitForExit(15000) | Out-Null
    }
    @{pid=$runProcess.Id;verifiedPath=$runExe;stoppedUtc=[DateTime]::UtcNow.ToString('o');
      preflight=[bool]$Preflight} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $runOut 'server_process_stopped.json') -Encoding UTF8
}

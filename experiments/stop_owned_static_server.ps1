param([Parameter(Mandatory=$true)][string]$RecordPath)
$ErrorActionPreference = 'Stop'
$stopRecord = Get-Content -LiteralPath $RecordPath -Raw | ConvertFrom-Json
$stopProcess = Get-Process -Id $stopRecord.pid -ErrorAction Stop
$stopExpectedPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'tools\llama-b11756\llama-server.exe')).Path
if ($stopProcess.Path -ne $stopExpectedPath) { throw 'Executable path differs from the experiment runtime.' }
if ($stopRecord.startedUtc -is [DateTime]) {
    $stopRecordedStart = $stopRecord.startedUtc.ToUniversalTime()
} elseif ($stopRecord.startedUtc -is [DateTimeOffset]) {
    $stopRecordedStart = $stopRecord.startedUtc.UtcDateTime
} else {
    $stopRecordedStart = [DateTimeOffset]::Parse([string]$stopRecord.startedUtc).UtcDateTime
}
$stopActualStart = $stopProcess.StartTime.ToUniversalTime()
if ([Math]::Abs(($stopRecordedStart-$stopActualStart).TotalSeconds) -gt 30) {
    throw 'Process start time differs from the recorded experiment launch; refusing to stop.'
}
Stop-Process -Id $stopProcess.Id -ErrorAction Stop
if (-not $stopProcess.WaitForExit(15000)) { throw 'Owned server did not exit within 15 seconds.' }
$stopLog = Join-Path (Split-Path -Parent $RecordPath) (([IO.Path]::GetFileNameWithoutExtension($RecordPath)) + '_stopped.json')
@{pid=$stopRecord.pid; verifiedPath=$stopExpectedPath; recordedStart=$stopRecord.startedUtc;
  actualStartUtc=$stopActualStart.ToString('o'); stoppedUtc=[DateTime]::UtcNow.ToString('o')} |
 ConvertTo-Json | Set-Content -LiteralPath $stopLog -Encoding UTF8
Write-Output "Stopped owned experiment server PID $($stopRecord.pid)"

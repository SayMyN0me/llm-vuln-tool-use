$ErrorActionPreference = 'Stop'
$arvoRoot = $PSScriptRoot
# The same folder as WSL sees it: C:\dir\sub becomes /mnt/c/dir/sub.
$arvoLauncher = '/mnt/' + $arvoRoot.Substring(0,1).ToLower() + ($arvoRoot.Substring(2) -replace '\\','/') + '/launch_arvo_docker.sh'
$arvoOut = Join-Path $arvoRoot 'results\arvo_dynamic_2026_11_07'
New-Item -ItemType Directory -Force -Path $arvoOut | Out-Null
$arvoRecord = Join-Path $arvoOut 'docker_process.json'
if (Test-Path -LiteralPath $arvoRecord) { throw 'Owned runtime record already exists; inspect it before restarting.' }
$arvoProc = Start-Process -FilePath 'wsl.exe' -ArgumentList @('-d','Ubuntu','-u','root','--','bash',('"' + $arvoLauncher + '"')) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $arvoOut 'docker.stdout.log') -RedirectStandardError (Join-Path $arvoOut 'docker.stderr.log')
@{pid=$arvoProc.Id; startedUtc=[DateTime]::UtcNow.ToString('o'); socket='/tmp/arvo-docker-20261107.sock'; data_root='/tmp/arvo-docker-data-20261107'; purpose='Owned isolated ARVO dynamic experiment runtime; not a system service'} | ConvertTo-Json | Set-Content -LiteralPath $arvoRecord -Encoding UTF8
Write-Output "Started owned ARVO runtime WSL wrapper PID $($arvoProc.Id)"

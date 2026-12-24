# Run-LiveTest.ps1 - makes real events, then checks that WinLogHunt finds them.
# It creates an administrator account and clears the System log: ONLY for a throw-away machine, as administrator.
param([Parameter(Mandatory = $true)][switch]$IUnderstandThisChangesTheComputer)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $IUnderstandThisChangesTheComputer) { throw 'Not confirmed.' }
$root = Split-Path $PSScriptRoot -Parent
$folder = Join-Path ([IO.Path]::GetTempPath()) ('wlh_' + [guid]::NewGuid().ToString('N'))
$name = 'wlh_test'

# By ID, because the names are translated: account management, security groups, process creation
foreach ($id in '{0CCE9235-69AE-11D9-BED3-505054503030}', '{0CCE9237-69AE-11D9-BED3-505054503030}', '{0CCE922B-69AE-11D9-BED3-505054503030}') {
    auditpol.exe /set /subcategory:$id /success:enable | Out-Null
    if ($LASTEXITCODE) { throw "auditpol failed for $id" }
}
$start = (Get-Date).AddSeconds(-5)
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$password = ConvertTo-SecureString ('aA1!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
try {
    New-LocalUser -Name $name -Password $password | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $name
    wevtutil.exe cl System
    Start-Sleep -Seconds 3
    $live = & (Join-Path $root 'WinLogHunt.ps1') -Live -Start $start -OutputFolder $folder -PassThru
    wevtutil.exe epl Security (Join-Path $folder 'Security.evtx')
    $file = & (Join-Path $root 'WinLogHunt.ps1') -Path $folder -Start $start -NoFiles -PassThru
}
finally { Remove-LocalUser -Name $name -ErrorAction SilentlyContinue }

$problems = @()
if (-not @($live.Findings | Where-Object { $_.Title -eq 'New account made administrator' -and $_.Account -like "*\$name" })) { $problems += 'live: the new administrator was not found' }
if (-not @($live.Findings | Where-Object { $_.Title -eq 'Event log cleared' -and $_.Details -like '*System log*' })) { $problems += 'live: the cleared log was not found' }
if (@($live.Coverage | Where-Object { $_.Log -eq 'Security' -and $_.Status -in 'READ', 'PARTIAL' }).Count -ne 1) { $problems += 'live: the Security log was not read' }
if (-not @($file.Findings | Where-Object { $_.Title -eq 'New account made administrator' })) { $problems += 'file: the new administrator was not found' }
if (@(Get-ChildItem $folder -Filter 'WinLogHunt_*').Count -ne 3) { $problems += 'the three report files were not written' }
Remove-Item -LiteralPath $folder -Recurse -Force
if ($problems.Count) { $problems | ForEach-Object { Write-Host "FAIL  $_" -ForegroundColor Red }; exit 1 }
Write-Host 'Live test passed.'
exit 0

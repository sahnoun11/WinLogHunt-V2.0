<#
.SYNOPSIS
    WinLogHunt 2.0 - finds signs of an attack in Windows event logs. Read-only.
.DESCRIPTION
    Reads the logs of this computer, or .evtx files from another one, looks for known attack behaviour and writes an
    HTML, CSV and JSON report. It always says which logs it could not read.
    Without parameters it shows a menu.
.PARAMETER Live
    Check this computer. Run PowerShell as administrator, or the Security log cannot be read.
.PARAMETER Path
    One or more .evtx files, or folders that contain them.
.PARAMETER Hours
    How far back to look. Default: 24 for this computer, everything for files.
.PARAMETER Start
    Look from this date (local time), instead of -Hours.
.PARAMETER End
    Look until this date (local time).
.PARAMETER OutputFolder
    Where to write the reports. Default: a WinLogHunt_Reports folder in the current folder.
.PARAMETER MinSeverity
    Hide findings below this level.
.PARAMETER MaxEvents
    Most events to read per query. The report says so when the limit is reached.
.PARAMETER NoFiles
    Show the result only, write no report.
.PARAMETER PassThru
    Return the result as an object, for your own scripts.
.EXAMPLE
    .\WinLogHunt.ps1 -Live -Hours 72
.EXAMPLE
    .\WinLogHunt.ps1 -Path D:\Evidence\PC01\Logs -OutputFolder D:\Reports
.LINK
    https://github.com/sahnoun11/WinLogHunt-V2.0
#>
[CmdletBinding(DefaultParameterSetName = 'Menu')]
param(
    [Parameter(ParameterSetName = 'Live', Mandatory = $true)][switch]$Live,
    [Parameter(ParameterSetName = 'Files', Mandatory = $true, Position = 0)][string[]]$Path,
    [ValidateRange(1, 87600)][int]$Hours,
    [datetime]$Start,
    [datetime]$End,
    [string]$OutputFolder = (Join-Path (Get-Location).ProviderPath 'WinLogHunt_Reports'),
    [ValidateSet('Low', 'Medium', 'High', 'Critical')][string]$MinSeverity = 'Low',
    [ValidateRange(100, 10000000)][int]$MaxEvents = 100000,
    [switch]$NoFiles,
    [switch]$PassThru
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$WlhVersion = '2.0.0'
. (Join-Path $PSScriptRoot 'lib\Collect.ps1')
. (Join-Path $PSScriptRoot 'lib\Detect.ps1')
. (Join-Path $PSScriptRoot 'lib\Report.ps1')

function Invoke-WinLogHunt {
    param([string[]]$Path, [datetime]$Start = [datetime]::MinValue, [datetime]$End = [datetime]::MaxValue)
    $data = Get-WlhEvents -Path $Path -Start $Start -End $End -MaxEvents $MaxEvents
    Write-Host "Looking for attack behaviour in $($data.Events.Count) events..."
    $result = Find-WlhThreats $data.Events $data.Coverage (Join-Path $PSScriptRoot 'rules\commands.json')
    $findings = @($result.Findings | Where-Object { $script:WlhSeverity[$_.Severity] -ge $script:WlhSeverity[$MinSeverity] })
    $reportEnd = $End; if ($End -eq [datetime]::MaxValue) { $reportEnd = Get-Date }
    $report = [pscustomobject]@{
        Version = $WlhVersion; Created = [datetime]::UtcNow; Start = $Start; End = $reportEnd
        Findings = $findings; Warnings = $result.Warnings; Coverage = $data.Coverage; Verdict = Get-Verdict $findings $data.Coverage
    }
    Show-WlhReport $report
    if (-not $NoFiles) { Write-Host "Report: $(Save-WlhReport $report $OutputFolder)" -ForegroundColor Green }
    if ($PassThru) { $report }
}

function Show-Menu {
    while ($true) {
        Write-Host ''
        Write-Host '1. Check this computer (last 24 hours)'
        Write-Host '2. Check this computer (choose how many hours)'
        Write-Host '3. Check .evtx files or a folder'
        Write-Host '4. Exit'
        $choice = Read-Host 'Your choice (1-4)'
        try {
            switch ($choice) {
                '1' { Invoke-WinLogHunt -Start (Get-Date).AddHours(-24) }
                '2' {
                    $answer = Read-Host 'Hours to look back'
                    if ($answer -match '^[1-9]\d{0,4}$') { Invoke-WinLogHunt -Start (Get-Date).AddHours( - [int]$answer) } else { Write-Host 'Please enter a number from 1 to 99999.' -ForegroundColor Yellow }
                }
                '3' { Invoke-WinLogHunt -Path (Read-Host 'File or folder').Trim('"', ' ') }
                '4' { return }
                default { Write-Host 'Please enter a number from 1 to 4.' -ForegroundColor Yellow }
            }
        }
        catch { Write-Host $_.Exception.Message -ForegroundColor Red }
    }
}

Write-Host "WinLogHunt $WlhVersion - Windows event log investigation, by Oussama Sahnoun" -ForegroundColor Cyan
if ($PSCmdlet.ParameterSetName -eq 'Menu') { Show-Menu; return }

$period = @{}
if ($PSBoundParameters.ContainsKey('Start')) { $period.Start = $Start }
elseif ($PSBoundParameters.ContainsKey('Hours')) { $period.Start = (Get-Date).AddHours(-$Hours) }
elseif ($Live) { $period.Start = (Get-Date).AddHours(-24) }
if ($PSBoundParameters.ContainsKey('End')) { $period.End = $End }
if ($period.ContainsKey('Start') -and $period.ContainsKey('End') -and $period.End -le $period.Start) { throw 'The end must be after the start.' }

if ($Live) { Invoke-WinLogHunt @period } else { Invoke-WinLogHunt -Path $Path @period }

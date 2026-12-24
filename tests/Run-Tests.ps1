# Run-Tests.ps1 - checks every detection with invented events. Needs no administrator rights and changes nothing.
#   powershell -ExecutionPolicy Bypass -File tests\Run-Tests.ps1
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'lib\Collect.ps1')
. (Join-Path $root 'lib\Detect.ps1')
. (Join-Path $root 'lib\Report.ps1')
$rulesFile = Join-Path $root 'rules\commands.json'
$script:Failed = 0; $script:Passed = 0; $script:Record = 0
$T0 = [datetime]::new(2026, 1, 15, 8, 0, 0, [DateTimeKind]::Utc)
$Audit = 'Microsoft-Windows-Security-Auditing'
$Eventlog = 'Microsoft-Windows-Eventlog'
$DefenderName = 'Microsoft-Windows-Windows Defender'

function Test-That {
    param([string]$Name, [scriptblock]$Check)
    try { $ok = [bool](& $Check); $why = '' } catch { $ok = $false; $why = " ($($_.Exception.Message))" }
    if ($ok) { $script:Passed++; Write-Host "  ok    $Name" } else { $script:Failed++; Write-Host "  FAIL  $Name$why" -ForegroundColor Red }
}

function New-Event {
    <# Built as real event XML, so the parser is tested as well. #>
    param([int]$Id, [hashtable]$Data = @{}, [double]$Minute = 0, [string]$Provider = $Audit, [string]$Log = 'Security', [string]$Computer = 'PC01')
    $script:Record++
    $fields = foreach ($k in $Data.Keys) { "<Data Name='$k'>$([Security.SecurityElement]::Escape([string]$Data[$k]))</Data>" }
    $time = $T0.AddMinutes($Minute).ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
    ConvertFrom-WlhXml ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='$Provider'/><EventID>$Id</EventID>" +
        "<TimeCreated SystemTime='$time'/><EventRecordID>$script:Record</EventRecordID><Channel>$Log</Channel><Computer>$Computer</Computer><Security UserID='S-1-5-18'/></System>" +
        "<EventData>$($fields -join '')</EventData></Event>") 'test'
}

$readAll = @([pscustomobject]@{ Log = 'Security'; Status = 'READ'; Events = 1; OldestEvent = $T0; Note = ''; Sha256 = '' })
function Find-In { param([object[]]$Events) (Find-WlhThreats $Events $readAll $rulesFile).Findings }
function Test-Has { param([object[]]$Found, [string]$Title, [string]$Severity) @($Found | Where-Object { $_ -and $_.Title -like $Title -and $_.Severity -eq $Severity }).Count -eq 1 }
function New-Failure { param([string]$User, [double]$Minute, [string]$Ip = '203.0.113.9') New-Event 4625 @{ TargetUserName = $User; TargetDomainName = 'LAB'; IpAddress = $Ip; LogonType = '3' } $Minute }
function New-Command { param([string]$Line) New-Event 4688 @{ CommandLine = $Line; SubjectUserName = 'eve'; SubjectDomainName = 'LAB' } }

Write-Host 'Failed logons'
$ten = @(0..11 | ForEach-Object { New-Failure 'admin' ($_ / 4) })
Test-That '12 failures in 3 minutes are reported' { $f = @(Find-In $ten); $f.Count -eq 1 -and (Test-Has $f '*password guessing*' 'High') -and $f[0].Count -eq 12 }
Test-That '9 failures are not' { @(Find-In $ten[0..8]).Count -eq 0 }
Test-That '12 failures spread over 100 minutes are not' { @(Find-In @(0..11 | ForEach-Object { New-Failure 'admin' ($_ * 9) })).Count -eq 0 }
$ok = New-Event 4624 @{ TargetUserName = 'Admin'; TargetDomainName = 'LAB'; IpAddress = '203.0.113.9'; LogonType = '3' } 10
Test-That 'a success after the failures is critical' { $f = @(Find-In ($ten + $ok)); $f.Count -eq 1 -and (Test-Has $f 'Successful logon after*' 'Critical') -and $f[0].Records -like "*Security#$($ok.RecordId)" }
$other = New-Event 4624 @{ TargetUserName = 'admin'; TargetDomainName = 'LAB'; IpAddress = '10.0.0.8'; LogonType = '3' } 10
Test-That 'a success from another address is not linked' { Test-Has (Find-In ($ten + $other)) '*password guessing*' 'High' }
$early = New-Event 4624 @{ TargetUserName = 'admin'; TargetDomainName = 'LAB'; IpAddress = '203.0.113.9'; LogonType = '3' } -30
Test-That 'a success before the failures is not linked' { Test-Has (Find-In (@($early) + $ten)) '*password guessing*' 'High' }
Test-That 'many accounts from one source is spraying' { Test-Has (Find-In @(0..11 | ForEach-Object { New-Failure "user$_" ($_ / 4) })) '*spraying*' 'High' }

Write-Host 'Accounts'
$sid = 'S-1-5-21-1-2-3-1105'
$new = New-Event 4720 @{ TargetUserName = 'helper'; TargetDomainName = 'PC01'; TargetSid = $sid; SubjectUserName = 'eve' } 0
$add = New-Event 4732 @{ TargetUserName = 'Administrateurs'; TargetSid = 'S-1-5-32-544'; MemberSid = $sid; MemberName = '-'; SubjectUserName = 'eve' } 5
Test-That 'new account made administrator (French group name)' { $f = @(Find-In @($new, $add)); $f.Count -eq 1 -and (Test-Has $f 'New account made*' 'High') -and $f[0].Account -eq 'PC01\helper' }
Test-That 'existing account made administrator' { Test-Has (Find-In @($add)) 'Account added to a privileged*' 'Medium' }
Test-That 'an ordinary group is ignored' { @(Find-In @(New-Event 4732 @{ TargetUserName = 'Users'; TargetSid = 'S-1-5-32-545'; MemberSid = $sid })).Count -eq 0 }
Test-That 'account name ending with $ is high' { Test-Has (Find-In @(New-Event 4720 @{ TargetUserName = 'svc$'; TargetSid = $sid })) 'User account created' 'High' }

Write-Host 'Hiding traces'
$cleared = ConvertFrom-WlhXml ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='$Eventlog'/><EventID>1102</EventID><TimeCreated SystemTime='2026-01-15T08:00:00Z'/>" +
    "<EventRecordID>1</EventRecordID><Channel>Security</Channel><Computer>PC01</Computer></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>" +
    "<SubjectUserName>eve</SubjectUserName><SubjectDomainName>LAB</SubjectDomainName></LogFileCleared></UserData></Event>") 'test'
Test-That 'cleared Security log, with the account' { $f = @(Find-In @($cleared)); (Test-Has $f 'Event log cleared' 'High') -and $f[0].Account -eq 'LAB\eve' }
Test-That 'event 104 from another program is ignored' { @(Find-In @(New-Event 104 @{} 0 'Some-Other-Program' 'System')).Count -eq 0 }
Test-That 'auditing removed' { Test-Has (Find-In @(New-Event 4719 @{ AuditPolicyChanges = '%%8448, %%8450'; SubjectUserSid = $sid; SubjectUserName = 'eve' })) 'Security auditing reduced' 'High' }
Test-That 'auditing added is ignored' { @(Find-In @(New-Event 4719 @{ AuditPolicyChanges = '%%8449, %%8451'; SubjectUserSid = $sid })).Count -eq 0 }

Write-Host 'Microsoft Defender'
$log = "$DefenderName/Operational"
Test-That 'malware detected' { Test-Has (Find-In @(New-Event 1116 @{ 'Threat Name' = 'Virus:DOS/EICAR_Test_File'; Path = 'file:_C:\x.com' } 0 $DefenderName $log)) 'Malware detected*' 'High' }
Test-That 'protection turned off' { Test-Has (Find-In @(New-Event 5001 @{} 0 $DefenderName $log)) '*protection turned off' 'High' }
Test-That 'the same malware in two files is one finding' { $f = @(Find-In @(1..2 | ForEach-Object { New-Event 1116 @{ 'Threat Name' = 'T'; Path = "file:_$_" } $_ $DefenderName $log })); $f.Count -eq 1 -and $f[0].Count -eq 2 -and $f[0].Details -like '*file:_1 | file:_2' }
Test-That 'protection turned off on two days is one finding with both dates' { $f = @(Find-In @(0, 1440 | ForEach-Object { New-Event 5001 @{} $_ $DefenderName $log })); $f.Count -eq 1 -and $f[0].Details -like '*2026-01-15, 2026-01-16' }
Test-That 'exclusion added' { Test-Has (Find-In @(New-Event 5007 @{ 'New Value' = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp = 0x0' } 0 $DefenderName $log)) 'Defender exclusion added' 'Medium' }
Test-That 'exclusion removed is ignored' { @(Find-In @(New-Event 5007 @{ 'Old Value' = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp = 0x0'; 'New Value' = '' } 0 $DefenderName $log)).Count -eq 0 }

Write-Host 'Remote Desktop'
Test-That 'from an Internet address' { Test-Has (Find-In @(New-Event 4624 @{ TargetUserName = 'bob'; IpAddress = '198.51.100.7'; LogonType = '10' })) 'Remote Desktop session*' 'High' }
Test-That 'from the local network is ignored' { @(Find-In @(New-Event 4624 @{ TargetUserName = 'bob'; IpAddress = '192.168.1.7'; LogonType = '10' })).Count -eq 0 }
$private = '10.1.2.3', '172.16.0.1', '172.31.255.1', '192.168.0.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '::1', 'fe80::1', 'fd00::1', 'LOCAL', ''
Test-That 'private and invalid addresses' { @($private | Where-Object { Test-PublicAddress $_ }).Count -eq 0 }
Test-That 'public addresses' { @('8.8.8.8', '172.32.0.1', '100.128.0.1', '2001:4860:4860::8888' | Where-Object { Test-PublicAddress $_ }).Count -eq 4 }

Write-Host 'Active Directory'
$roast = @(1..6 | ForEach-Object { New-Event 4769 @{ TargetUserName = 'eve@LAB'; ServiceName = "sql$_"; TicketEncryptionType = '0x17'; IpAddress = '::ffff:10.0.0.5' } ($_ / 10) 'Microsoft-Windows-Security-Auditing' 'Security' 'DC01' })
Test-That 'Kerberoasting, with a clean source address' { $f = @(Find-In $roast); (Test-Has $f '*Kerberoasting*' 'High') -and $f[0].Source -eq '10.0.0.5' }
Test-That 'one old service is ignored' { @(Find-In $roast[0..0]).Count -eq 0 }
Test-That 'AS-REP roasting' { Test-Has (Find-In @(New-Event 4768 @{ TargetUserName = 'old'; PreAuthType = '0'; Status = '0x0' })) '*AS-REP*' 'Medium' }
$replicate = @{ Properties = '%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}'; SubjectDomainName = 'LAB' }
Test-That 'DCSync by a user' { Test-Has (Find-In @(New-Event 4662 ($replicate + @{ SubjectUserName = 'eve' }))) '*DCSync*' 'Critical' }
Test-That 'replication by a domain controller is ignored' { @(Find-In @(New-Event 4662 ($replicate + @{ SubjectUserName = 'DC02$' }))).Count -eq 0 }

Write-Host 'Commands: one example that must match for every rule'
$examples = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'examples.json')) | ConvertFrom-Json
$service = { param($p) New-Event 7045 @{ ServiceName = 'svc'; ImagePath = $p; AccountName = 'LocalSystem' } 0 'Service Control Manager' 'System' }
$bad = [ordered]@{}
foreach ($example in $examples.suspicious.PSObject.Properties) {
    $text = $example.Value.text
    if ($text.Contains('{encoded}')) { $text = $text.Replace('{encoded}', [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($example.Value.encoded))) }
    if ($example.Value.kind -eq 'service') { $bad[$example.Name] = & $service $text } else { $bad[$example.Name] = New-Command $text }
}
$rules = @(Get-WlhCommandRules $rulesFile)
Test-That 'every rule has an example here' { (@($rules.Id | Sort-Object) -join ' ') -eq (@($bad.Keys | Sort-Object) -join ' ') }
foreach ($id in $bad.Keys) {
    $title = @($rules | Where-Object { $_.Id -eq $id })[0].Title
    Test-That $id { @(Find-In @($bad[$id]) | Where-Object { $_.Title -eq $title }).Count -eq 1 }
}
Test-That 'an encoded command is decoded and checked' { $f = @(Find-In @($bad['encoded-powershell'])); @($f | Where-Object { $_.Title -eq 'Script downloaded and run directly' -and $_.Details -like '*198.51.100.7*' }).Count -eq 1 }

Write-Host 'Commands: normal work that must not match'
foreach ($line in $examples.normal) { Test-That $line { @(Find-In @(New-Command $line)).Count -eq 0 } }
Test-That 'normal service' { @(Find-In @(& $service '"C:\Program Files\Vendor\agent.exe" -run')).Count -eq 0 }

Write-Host 'Scripts and tasks'
$parts = @((New-Event 4104 @{ ScriptBlockId = 'a'; MessageNumber = 2; MessageTotal = 2; ScriptBlockText = $examples.split_script[1] } 0 'Microsoft-Windows-PowerShell' 'PS'), (New-Event 4104 @{ ScriptBlockId = 'a'; MessageNumber = 1; MessageTotal = 2; ScriptBlockText = $examples.split_script[0] } 0 'Microsoft-Windows-PowerShell' 'PS'))
Test-That 'a script split over two events is joined in order' { Test-Has (Find-In $parts) 'Backups or recovery*' 'Critical' }
$task = New-Event 4698 @{ TaskName = '\Updater'; TaskContent = '<Task><Description>powershell</Description><Exec><Command>C:\Users\Public\a.exe</Command><Arguments>-x &amp; y</Arguments></Exec></Task>' }
Test-That 'task starting a file from a public folder' { $f = @(Find-In @($task)); $f.Count -eq 1 -and $f[0].Details -like "*'\Updater'*" }

Write-Host 'Honest results'
$denied = @([pscustomobject]@{ Log = 'Security'; Status = 'ACCESS DENIED'; Events = 0; OldestEvent = $null; Note = 'x'; Sha256 = '' })
Test-That 'an unread log makes the verdict INCOMPLETE' { (Get-Verdict @() $denied) -match 'INCOMPLETE' }
Test-That 'nothing found is never called safe' { $v = Get-Verdict @() $readAll; $v -match 'does not prove' -and $v -notmatch 'safe' }
Test-That 'the unread Security log is named' { (@((Find-WlhThreats @() $denied $rulesFile).Warnings) -join ' ') -match 'Security log was not read' }
Test-That 'missing command lines are named' { (@((Find-WlhThreats @(New-Command '') $readAll $rulesFile).Warnings) -join ' ') -match 'without their command line' }

Write-Host 'Reports'
$folder = Join-Path ([IO.Path]::GetTempPath()) ('wlh_' + [guid]::NewGuid().ToString('N'))
try {
    $evil = New-Event 4720 @{ TargetUserName = '=cmd|calc<script>alert(1)</script>'; TargetSid = $sid; SubjectUserName = [string][char]0xE9 + 'ric' }
    $found = @(Find-In @($evil))
    $report = [pscustomobject]@{ Version = 'test'; Created = $T0; Start = $T0; End = $T0.AddHours(1); Findings = $found; Warnings = @('w'); Coverage = $readAll; Verdict = 'v' }
    $htmlFile = Save-WlhReport $report $folder
    $html = [IO.File]::ReadAllText($htmlFile)
    $csv = @(Import-Csv ($htmlFile -replace 'html$', 'csv') -Encoding UTF8)
    $json = [IO.File]::ReadAllText(($htmlFile -replace 'html$', 'json')) | ConvertFrom-Json
    Test-That 'text from a log cannot become code in the HTML' { $html -notmatch '<script' -and $html -match '&lt;script&gt;' }
    Test-That 'text from a log cannot become a formula in Excel' { $csv[0].Account[0] -eq "'" }
    Test-That 'accents are kept' { $csv[0].Details -like "*$([char]0xE9)ric*" -and @($json.findings)[0].Details -like "*$([char]0xE9)ric*" }
    Test-That 'JSON holds the finding and its time' { @($json.findings).Count -eq 1 -and $json.verdict -eq 'v' }
    $empty = [pscustomobject]@{ Version = 'test'; Created = $T0.AddDays(1); Start = $T0; End = $T0; Findings = @(); Warnings = @(); Coverage = $readAll; Verdict = 'v' }
    Test-That 'a report without findings can be written' { Test-Path (Save-WlhReport $empty $folder) }
}
finally { if (Test-Path $folder) { Remove-Item -LiteralPath $folder -Recurse -Force } }

Write-Host ''
Write-Host "$script:Passed passed, $script:Failed failed"
if ($script:Failed) { exit 1 }

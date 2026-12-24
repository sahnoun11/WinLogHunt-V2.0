# Detect.ps1 - turns events into findings. Each finding says what was seen, why it matters and what could explain it.

$script:WlhLimits = @{
    FailedLogons      = 10   # failures from one source...
    WindowMinutes     = 10   # ...within this time
    SprayAccounts     = 8    # different accounts tried by one source
    SuccessWithinMin  = 60   # a success this long after the failures
    KerberosServices  = 5    # different services asked for with old encryption
    NewAdminHours     = 24   # account created, then made administrator
}
$script:WlhSeverity = @{ Critical = 4; High = 3; Medium = 2; Low = 1 }

function Get-Field {
    param($Item, [string]$Name)
    if ($Item.Data.ContainsKey($Name)) { return ([string]$Item.Data[$Name]).Trim() }
    return ''
}

function Get-Account {
    param($Item, [string]$Prefix)
    $user = Get-Field $Item "${Prefix}UserName"
    $domain = Get-Field $Item "${Prefix}DomainName"
    if ($user -in '', '-') { return '' }
    if ($domain -in '', '-') { return $user }
    return "$domain\$user"
}

function Get-Origin {
    <# Where a logon came from: address, else computer name. #>
    param($Item)
    foreach ($name in 'IpAddress', 'Address', 'WorkstationName') {
        $value = (Get-Field $Item $name) -replace '^::ffff:', ''
        if ($value -notin '', '-') { return $value }
    }
    return ''
}

function Test-PublicAddress {
    param([string]$Address)
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $false }
    if ([Net.IPAddress]::IsLoopback($ip)) { return $false }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 16) { return -not ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or ($b[0] -band 0xFE) -eq 0xFC -or $ip.Equals([Net.IPAddress]::IPv6Any)) }
    return -not ($b[0] -in 0, 10, 127 -or $b[0] -ge 224 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
}

function New-Finding {
    param([string]$Severity, [string]$Title, [string]$Technique, [object[]]$Items, [string]$Account = '', [string]$Source = '',
        [string]$Details = '', [string]$Benign = '', [string]$Next = '')
    $sorted = @($Items | Sort-Object Time)
    # First and last: the last one is often the one that matters, such as the logon that worked
    $records = @($sorted | ForEach-Object { "$($_.Log)#$($_.RecordId)" })
    if ($records.Count -gt 10) { $records = @($records[0..4]) + '...' + @($records[-5..-1]) }
    [pscustomobject]@{
        Severity = $Severity; Title = $Title; Technique = $Technique
        FirstSeen = $sorted[0].Time; LastSeen = $sorted[-1].Time; Count = $sorted.Count
        Computer = $sorted[0].Computer; Account = $Account; Source = $Source; Details = $Details
        PossibleBenignReason = $Benign; NextStep = $Next
        EventIds = (@($sorted | ForEach-Object { $_.Id } | Sort-Object -Unique) -join ', ')
        Records = $records -join ', '
        File = (@($sorted | ForEach-Object { $_.Origin } | Sort-Object -Unique) -join ', ')
    }
}

function Group-Items {
    <# Faster than Group-Object on Windows PowerShell 5.1. #>
    param([object[]]$Items, [scriptblock]$Key)
    $groups = [ordered]@{}
    foreach ($item in $Items) {
        $name = [string](& $Key $item)
        if (-not $groups.Contains($name)) { $groups[$name] = New-Object System.Collections.Generic.List[object] }
        $groups[$name].Add($item)
    }
    return $groups
}

function Find-FailedLogons {
    param([object[]]$Events)
    $limits = $script:WlhLimits
    $window = [timespan]::FromMinutes($limits.WindowMinutes)
    $failures = @($Events | Where-Object { $_.Id -eq 4625 -or ($_.Id -eq 4771 -and (Get-Field $_ 'Status') -eq '0x18') })
    if (-not $failures.Count) { return }
    $successes = Group-Items @($Events | Where-Object { $_.Id -eq 4624 }) { param($e) "$($e.Computer)|$(Get-Origin $e)" }

    $groups = Group-Items $failures { param($e) "$($e.Computer)|$(Get-Origin $e)" }
    foreach ($key in $groups.Keys) {
        # Split into series separated by a quiet period, then keep series that are dense enough
        $series = New-Object System.Collections.Generic.List[object]
        $current = New-Object System.Collections.Generic.List[object]
        foreach ($e in $groups[$key]) {
            if ($current.Count -and ($e.Time - $current[$current.Count - 1].Time) -gt $window) { $series.Add($current); $current = New-Object System.Collections.Generic.List[object] }
            $current.Add($e)
        }
        $series.Add($current)
        foreach ($burst in $series) {
            $dense = $false
            for ($i = $limits.FailedLogons - 1; $i -lt $burst.Count; $i++) {
                if (($burst[$i].Time - $burst[$i - $limits.FailedLogons + 1].Time) -le $window) { $dense = $true; break }
            }
            if (-not $dense) { continue }
            $origin = Get-Origin $burst[0]
            $accounts = @($burst | ForEach-Object { (Get-Field $_ 'TargetUserName').ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
            $shown = ($accounts | Select-Object -First 10) -join ', '
            if ($accounts.Count -gt 10) { $shown += " and $($accounts.Count - 10) more" }
            if (-not $origin) { $originText = 'an unknown source' } else { $originText = $origin }

            $after = @()
            if ($origin -and $successes.Contains($key)) {
                $limit = $burst[$burst.Count - 1].Time.AddMinutes($limits.SuccessWithinMin)
                $after = @($successes[$key] | Where-Object { $_.Time -ge $burst[0].Time -and $_.Time -le $limit -and $accounts -contains (Get-Field $_ 'TargetUserName').ToLowerInvariant() })
            }
            if ($after.Count) {
                New-Finding 'Critical' 'Successful logon after many failures' 'T1110' (@($burst) + $after) -Account (Get-Account $after[0] 'Target') -Source $origin `
                    -Details "$($burst.Count) failed logons from $originText, then a success at $($after[0].Time.ToString('yyyy-MM-dd HH:mm:ss')) UTC. Accounts tried: $shown" `
                    -Benign 'A person or a service with an old saved password that was then corrected.' `
                    -Next 'Ask the account owner. If it was not them: disable the account, isolate the computer and review what happened after this time.'
            }
            elseif ($accounts.Count -ge $limits.SprayAccounts) {
                New-Finding 'High' 'Many accounts tried from one source (password spraying)' 'T1110.003' $burst -Source $origin `
                    -Details "$($burst.Count) failed logons on $($accounts.Count) accounts from ${originText}: $shown" `
                    -Benign 'A shared server or a proxy used by many people.' -Next 'Find the source, block it, and look for successful logons from it on other computers.'
            }
            else {
                New-Finding 'High' 'Many failed logons (password guessing)' 'T1110.001' $burst -Source $origin `
                    -Details "$($burst.Count) failed logons from $originText on: $shown" `
                    -Benign 'A service, a phone or a mapped drive with an old password.' -Next 'Find the source and check whether the account is used elsewhere.'
            }
        }
    }
}

function Find-AccountChanges {
    param([object[]]$Events)
    $created = @($Events | Where-Object { $_.Id -eq 4720 })
    $promoted = @{}
    foreach ($e in ($Events | Where-Object { $_.Id -in 4728, 4732, 4756 })) {
        $group = Get-Field $e 'TargetSid'
        $admin = $group -match '^S-1-5-32-(544|548|549|551)$' -or $group -match '^S-1-5-21-.+-(512|518|519)$'
        $remote = $group -eq 'S-1-5-32-555'
        if (-not ($admin -or $remote)) { continue }
        $member = Get-Field $e 'MemberSid'
        $name = Get-Field $e 'MemberName'
        $new = @($created | Where-Object { $_.Computer -eq $e.Computer -and (Get-Field $_ 'TargetSid') -eq $member -and $member -and $_.Time -le $e.Time -and ($e.Time - $_.Time).TotalHours -le $script:WlhLimits.NewAdminHours })
        if ($new.Count) { $name = Get-Account $new[0] 'Target' }
        if ($name -in '', '-') { $name = $member }
        $by = Get-Account $e 'Subject'
        $groupName = Get-Field $e 'TargetUserName'
        if ($new.Count -and $admin) {
            $promoted[$member] = $true
            New-Finding 'High' 'New account made administrator' 'T1136' ($new + $e) -Account $name `
                -Details "Created at $($new[0].Time.ToString('yyyy-MM-dd HH:mm:ss')) UTC, then added to '$groupName' by $by" `
                -Benign 'Computer setup or a new administrator.' -Next 'Confirm with the person who made the change. If unknown: disable the account.'
        }
        elseif ($admin) {
            New-Finding 'Medium' 'Account added to a privileged group' 'T1098' $e -Account $name -Details "Added to '$groupName' by $by" `
                -Benign 'Normal administration.' -Next 'Check that there is a request for this change.'
        }
        else {
            New-Finding 'Low' 'Account allowed to use Remote Desktop' 'T1021.001' $e -Account $name -Details "Added to '$groupName' by $by" -Benign 'Normal administration.' -Next 'Check that there is a request for this change.'
        }
    }
    foreach ($e in $created) {
        if ($promoted.ContainsKey((Get-Field $e 'TargetSid'))) { continue }
        $severity = 'Low'; $details = "Created by $(Get-Account $e 'Subject')"
        if ((Get-Field $e 'TargetUserName').EndsWith('$')) { $severity = 'High'; $details += '. The name ends with $, which hides the account in some lists.' }
        New-Finding $severity 'User account created' 'T1136' $e -Account (Get-Account $e 'Target') -Details $details -Benign 'Normal administration.' -Next 'Check that the account is expected.'
    }
}

function Find-Tampering {
    param([object[]]$Events)
    foreach ($e in ($Events | Where-Object { $_.Id -in 1102, 104 -and $_.Provider -eq 'Microsoft-Windows-Eventlog' })) {
        $which = Get-Field $e 'Channel'
        if ($e.Id -eq 1102) { $which = 'Security' }
        New-Finding 'High' 'Event log cleared' 'T1070.001' $e -Account (Get-Account $e 'Subject') -Details "The $which log was cleared. Everything before this time is missing from it." `
            -Benign 'Test machines and image preparation. Rare on computers in use.' -Next 'Look for a copy of the older events: SIEM, forwarded events, backups, shadow copies.'
    }
    foreach ($e in ($Events | Where-Object { $_.Id -eq 4719 })) {
        if ((Get-Field $e 'AuditPolicyChanges') -notmatch '%%8448|%%8450') { continue }  # 8448 success removed, 8450 failure removed
        $severity = 'High'
        if ((Get-Field $e 'SubjectUserSid') -eq 'S-1-5-18') { $severity = 'Low' }
        New-Finding $severity 'Security auditing reduced' 'T1562.002' $e -Account (Get-Account $e 'Subject') -Details "Audit category removed: $(Get-Field $e 'SubcategoryGuid')" `
            -Benign 'A Group Policy update, usually shown as the computer account.' -Next 'Compare with your audit policy. Later events may be missing.'
    }
    $defender = @($Events | Where-Object { $_.Provider -eq 'Microsoft-Windows-Windows Defender' })
    # Grouped by threat, not by file: months of history must stay readable
    $threats = Group-Items @($defender | Where-Object { $_.Id -eq 1116 }) { param($e) "$($e.Computer)|$(Get-Field $e 'Threat Name')" }
    foreach ($group in $threats.Values) {
        $paths = @($group | ForEach-Object { Get-Field $_ 'Path' } | Where-Object { $_ } | Select-Object -Unique)
        $details = "$(Get-Field $group[0] 'Threat Name') in: $(($paths | Select-Object -First 5) -join ' | ')"
        if ($paths.Count -gt 5) { $details += " and $($paths.Count - 5) more" }
        New-Finding 'High' 'Malware detected by Microsoft Defender' 'T1204' $group -Account (Get-Field $group[0] 'Detection User') -Details $details `
            -Benign 'Test files, security tools, and scripts that only look suspicious.' -Next 'Check in Defender that it was removed, and how the file arrived.'
    }
    $names = @{ 5001 = 'Real-time protection was turned off'; 5010 = 'Scanning for malware was turned off'; 5012 = 'Scanning for viruses was turned off' }
    $off = Group-Items @($defender | Where-Object { $names.ContainsKey($_.Id) }) { param($e) "$($e.Computer)|$($e.Id)" }
    foreach ($group in $off.Values) {
        $days = @($group | ForEach-Object { $_.Time.ToString('yyyy-MM-dd') } | Select-Object -Unique)
        $details = "$($names[$group[0].Id]) $($group.Count) time(s), on: $(($days | Select-Object -Last 10) -join ', ')"
        if ($days.Count -gt 10) { $details += " (the last 10 of $($days.Count) days)" }
        New-Finding 'High' 'Microsoft Defender protection turned off' 'T1562.001' $group -Details $details -Benign 'Another antivirus was installed, or an update restarted Defender.' `
            -Next 'Check whether protection is on again and who changed it.'
    }
    $exclusions = Group-Items @($defender | Where-Object { $_.Id -eq 5007 -and (Get-Field $_ 'New Value') -match '\\Exclusions\\' }) { param($e) "$($e.Computer)|$(Get-Field $e 'New Value')" }
    foreach ($group in $exclusions.Values) {
        New-Finding 'Medium' 'Defender exclusion added' 'T1562.001' $group -Details (Get-Field $group[0] 'New Value') -Benign 'Exclusions requested by a software vendor.' -Next 'Scan the excluded folder or file.'
    }
}

function Find-RemoteDesktop {
    param([object[]]$Events)
    $logons = @($Events | Where-Object {
            (($_.Id -eq 4624 -and (Get-Field $_ 'LogonType') -eq '10') -or ($_.Id -in 21, 25 -and $_.Provider -like '*TerminalServices*')) -and (Test-PublicAddress (Get-Origin $_)) })
    $groups = Group-Items $logons {
        param($e)
        $user = Get-Field $e 'TargetUserName'; if (-not $user) { $user = (Get-Field $e 'User') -replace '^.*\\', '' }
        "$($e.Computer)|$(Get-Origin $e)|$($user.ToLowerInvariant())"
    }
    foreach ($group in $groups.Values) {
        $account = Get-Account $group[0] 'Target'; if (-not $account) { $account = Get-Field $group[0] 'User' }
        New-Finding 'High' 'Remote Desktop session from an Internet address' 'T1133' $group -Account $account -Source (Get-Origin $group[0]) `
            -Details 'This computer accepts Remote Desktop directly from the Internet.' -Benign 'An authorised person connecting from home.' `
            -Next 'Confirm with the user. Put Remote Desktop behind a VPN with multi-factor authentication.'
    }
}

function Find-DirectoryAttacks {
    param([object[]]$Events)
    $tickets = @($Events | Where-Object { $_.Id -eq 4769 -and (Get-Field $_ 'TicketEncryptionType') -eq '0x17' -and (Get-Field $_ 'ServiceName') -notmatch '\$$|^krbtgt$' })
    $groups = Group-Items $tickets { param($e) "$($e.Computer)|$(Get-Field $e 'TargetUserName')" }
    foreach ($group in $groups.Values) {
        $best = @()
        for ($i = 0; $i -lt $group.Count; $i++) {
            $end = $group[$i].Time.AddMinutes($script:WlhLimits.WindowMinutes)
            $services = @(for ($j = $i; $j -lt $group.Count -and $group[$j].Time -le $end; $j++) { Get-Field $group[$j] 'ServiceName' }) | Sort-Object -Unique
            if (@($services).Count -gt $best.Count) { $best = @($services) }
        }
        if ($best.Count -lt $script:WlhLimits.KerberosServices) { continue }
        New-Finding 'High' 'Many service tickets with weak encryption (Kerberoasting)' 'T1558.003' $group -Account (Get-Field $group[0] 'TargetUserName') -Source (Get-Origin $group[0]) `
            -Details "$($best.Count) services within $($script:WlhLimits.WindowMinutes) minutes: $(($best | Select-Object -First 10) -join ', ')" `
            -Benign 'Old applications that only support RC4, and vulnerability scanners.' -Next 'Change the passwords of these service accounts to long random ones and move them to AES.'
    }
    $open = Group-Items @($Events | Where-Object { $_.Id -eq 4768 -and (Get-Field $_ 'PreAuthType') -eq '0' -and (Get-Field $_ 'Status') -eq '0x0' }) { param($e) "$($e.Computer)|$(Get-Field $e 'TargetUserName')" }
    foreach ($group in $open.Values) {
        New-Finding 'Medium' 'Ticket given without a password check (AS-REP roasting)' 'T1558.004' $group -Account (Get-Field $group[0] 'TargetUserName') -Source (Get-Origin $group[0]) `
            -Details 'Kerberos pre-authentication is turned off for this account.' -Benign 'An old application needs it.' -Next 'Turn pre-authentication on, and change the password of the account.'
    }
    $sync = @($Events | Where-Object { $_.Id -eq 4662 -and (Get-Field $_ 'Properties') -match '1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c' -and (Get-Field $_ 'SubjectUserName') -notmatch '\$$' })
    foreach ($group in (Group-Items $sync { param($e) "$($e.Computer)|$(Get-Account $e 'Subject')" }).Values) {
        New-Finding 'Critical' 'Domain passwords requested by replication (DCSync)' 'T1003.006' $group -Account (Get-Account $group[0] 'Subject') `
            -Details 'A user account asked for the data that domain controllers copy to each other, including password hashes.' `
            -Benign 'Microsoft Entra Connect accounts (names starting with MSOL_).' -Next 'Unless it is Entra Connect, treat the whole domain as compromised.'
    }
}

function Get-DecodedCommand {
    param([string]$Text)
    $match = [regex]::Match($Text, '(?i)\s[-/]e[ncodemat]*\s+["'']?([A-Za-z0-9+/=]{20,})')
    if (-not $match.Success) { return '' }
    try { $decoded = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($match.Groups[1].Value)) } catch { return '' }
    if ($decoded -match '[\x20-\x7E]{6,}') { return $decoded }
    return ''
}

function Get-WlhCommandRules {
    param([string]$File)
    # Two steps on purpose: Windows PowerShell 5.1 returns a JSON list as one object
    $list = Get-Content -LiteralPath $File -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($rule in $list) {
        [pscustomobject]@{
            Id = $rule.id; Title = $rule.title; Severity = $rule.severity; Technique = $rule.technique; Scope = @($rule.scope); Benign = $rule.benign
            Regex = New-Object regex($rule.pattern, [Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline, CultureInvariant', [timespan]::FromSeconds(2))
        }
    }
}

function Get-CommandItems {
    <# Every text that can contain a command: processes, script blocks, services and tasks. #>
    param([object[]]$Events)
    foreach ($e in $Events) {
        if ($e.Id -eq 4688) { $scope = 'command'; $text = Get-Field $e 'CommandLine'; $user = Get-Account $e 'Subject' }
        elseif ($e.Id -eq 1 -and $e.Provider -eq 'Microsoft-Windows-Sysmon') { $scope = 'command'; $text = Get-Field $e 'CommandLine'; $user = Get-Field $e 'User' }
        elseif ($e.Id -eq 7045) { $scope = 'service'; $text = Get-Field $e 'ImagePath'; $user = Get-Field $e 'AccountName' }
        elseif ($e.Id -eq 4697) { $scope = 'service'; $text = Get-Field $e 'ServiceFileName'; $user = Get-Account $e 'Subject' }
        elseif ($e.Id -eq 4698) { $scope = 'task'; $text = Get-Field $e 'TaskContent'; $user = Get-Account $e 'Subject' }
        else { continue }
        if ($scope -eq 'task') {
            # Only what the task runs; the rest of the definition is noise
            $parts = foreach ($tag in 'Command', 'Arguments') { foreach ($m in [regex]::Matches($text, "(?s)<$tag>(.*?)</$tag>")) { [Net.WebUtility]::HtmlDecode($m.Groups[1].Value) } }
            $text = $parts -join ' '
        }
        if ($text) { [pscustomobject]@{ Scope = $scope; Text = $text; User = $user; Events = @($e) } }
    }
    # A long script is written in several events
    $blocks = Group-Items @($Events | Where-Object { $_.Id -eq 4104 }) { param($e) "$($e.Computer)|$(Get-Field $e 'ScriptBlockId')" }
    foreach ($group in $blocks.Values) {
        $ordered = @($group | Sort-Object { [int](Get-Field $_ 'MessageNumber') })
        $text = ($ordered | ForEach-Object { $_.Data['ScriptBlockText'] }) -join ''
        if ($text) { [pscustomobject]@{ Scope = 'script'; Text = $text; User = $group[0].UserSid; Events = $ordered } }
    }
}

function Find-SuspiciousCommands {
    param([object[]]$Events, [object[]]$Rules, [System.Collections.Generic.List[string]]$Warnings)
    $hits = foreach ($item in (Get-CommandItems $Events)) {
        $decoded = ''
        if ($item.Scope -ne 'script') { $decoded = Get-DecodedCommand $item.Text }
        foreach ($rule in $Rules) {
            if ($rule.Scope -notcontains $item.Scope) { continue }
            try {
                $match = $rule.Regex.Match($item.Text)
                $where = $item.Text
                if (-not $match.Success -and $decoded) { $match = $rule.Regex.Match($decoded); $where = $decoded }
            }
            catch [Text.RegularExpressions.RegexMatchTimeoutException] { $Warnings.Add("Rule '$($rule.Id)' was too slow on one long text (record $($item.Events[0].RecordId)) and was skipped for it."); continue }
            if (-not $match.Success) { continue }
            $from = [Math]::Max(0, $match.Index - 80)
            $excerpt = $where.Substring($from, [Math]::Min(500, $where.Length - $from)) -replace '\s+', ' '
            if ($from) { $excerpt = "...$excerpt" }
            if ($from + 500 -lt $where.Length) { $excerpt += '...' }
            if ($decoded -and $where -ne $decoded) { $excerpt += " | Decoded: " + ($decoded.Substring(0, [Math]::Min(500, $decoded.Length)) -replace '\s+', ' ') }
            elseif ($decoded) { $excerpt = "Decoded: $excerpt" }
            [pscustomobject]@{ Rule = $rule; Item = $item; Excerpt = $excerpt }
        }
    }
    $groups = Group-Items @($hits) { param($h) "$($h.Rule.Id)|$($h.Item.Events[0].Computer)|$($h.Item.User)|$($h.Item.Scope)|$($h.Excerpt)" }
    foreach ($group in $groups.Values) {
        $first = $group[0]; $rule = $first.Rule
        $what = @{ command = 'Program started'; script = 'PowerShell script'; service = 'New service'; task = 'New scheduled task' }[$first.Item.Scope]
        $name = Get-Field $first.Item.Events[0] 'ServiceName'
        if (-not $name) { $name = Get-Field $first.Item.Events[0] 'TaskName' }
        if ($name) { $what += " '$name'" }
        New-Finding $rule.Severity $rule.Title $rule.Technique @($group | ForEach-Object { $_.Item.Events[0] }) -Account $first.Item.User -Details "${what}: $($first.Excerpt)" `
            -Benign $rule.Benign -Next 'Check who ran it, what started it, and what happened next on this computer.'
    }
}

function Get-VisibilityWarnings {
    <# What Windows was not recording. Silence in these areas proves nothing. #>
    param([object[]]$Events, [object[]]$Coverage)
    $security = @($Coverage | Where-Object { $_.Log -eq 'Security' -or $_.Log -like '*Security*.evtx' })
    $readable = @($security | Where-Object { $_.Status -in 'READ', 'PARTIAL' })
    if (-not $readable.Count) { 'The Security log was not read. Logons, new accounts, programs and scheduled tasks could NOT be checked.' }
    else {
        $programs = @($Events | Where-Object { $_.Id -eq 4688 })
        $sysmon = @($Events | Where-Object { $_.Id -eq 1 -and $_.Provider -eq 'Microsoft-Windows-Sysmon' })
        if (-not $programs.Count -and -not $sysmon.Count) { 'No record of started programs (event 4688 or Sysmon). Turn on "Audit Process Creation".' }
        elseif (-not $sysmon.Count -and -not @($programs | Where-Object { Get-Field $_ 'CommandLine' }).Count) { 'Started programs are recorded without their command line. Turn on "Include command line in process creation events".' }
    }
    if (-not @($Events | Where-Object { $_.Id -eq 4104 }).Count) { 'No PowerShell script content recorded in this period. Check that "PowerShell Script Block Logging" is on.' }
}

function Find-WlhThreats {
    param([object[]]$Events, [object[]]$Coverage, [string]$RulesFile)
    $warnings = New-Object System.Collections.Generic.List[string]
    $findings = @()
    if ($Events.Count) {
        $findings += Find-FailedLogons $Events
        $findings += Find-AccountChanges $Events
        $findings += Find-Tampering $Events
        $findings += Find-RemoteDesktop $Events
        $findings += Find-DirectoryAttacks $Events
        $findings += Find-SuspiciousCommands $Events @(Get-WlhCommandRules $RulesFile) $warnings
    }
    foreach ($text in (Get-VisibilityWarnings $Events $Coverage)) { $warnings.Add($text) }
    [pscustomobject]@{
        Findings = @($findings | Where-Object { $_ } | Sort-Object @{ Expression = { $script:WlhSeverity[$_.Severity] }; Descending = $true }, FirstSeen)
        Warnings = @($warnings | Select-Object -Unique)
    }
}

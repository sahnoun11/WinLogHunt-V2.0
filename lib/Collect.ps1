# Collect.ps1 - reads Windows event logs (live or .evtx files) and says honestly what could not be read.

# What to read: provider, the live log it writes to, event IDs and an optional extra filter to skip noise.
$script:WlhSources = @(
    @{ Log = 'Security'; Provider = 'Microsoft-Windows-Security-Auditing'; Ids = 4625, 4688, 4697, 4698, 4719, 4720, 4728, 4732, 4756, 4771 }
    @{ Log = 'Security'; Provider = 'Microsoft-Windows-Security-Auditing'; Ids = @(4624); Extra = "EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']" }
    @{ Log = 'Security'; Provider = 'Microsoft-Windows-Security-Auditing'; Ids = @(4662); Extra = "EventData[Data[@Name='AccessMask']='0x100']" }
    @{ Log = 'Security'; Provider = 'Microsoft-Windows-Security-Auditing'; Ids = @(4768); Extra = "EventData[Data[@Name='PreAuthType']='0']" }
    @{ Log = 'Security'; Provider = 'Microsoft-Windows-Security-Auditing'; Ids = @(4769); Extra = "EventData[Data[@Name='TicketEncryptionType']='0x17']" }
    @{ Log = 'Security'; Provider = 'Microsoft-Windows-Eventlog'; Ids = @(1102) }
    @{ Log = 'System'; Provider = 'Microsoft-Windows-Eventlog'; Ids = @(104) }
    @{ Log = 'System'; Provider = 'Service Control Manager'; Ids = @(7045) }
    @{ Log = 'Microsoft-Windows-PowerShell/Operational'; Provider = 'Microsoft-Windows-PowerShell'; Ids = @(4104) }
    @{ Log = 'Microsoft-Windows-Windows Defender/Operational'; Provider = 'Microsoft-Windows-Windows Defender'; Ids = 1116, 5001, 5007, 5010, 5012 }
    @{ Log = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Provider = 'Microsoft-Windows-TerminalServices-LocalSessionManager'; Ids = 21, 25 }
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Provider = 'Microsoft-Windows-Sysmon'; Ids = @(1); Optional = $true }
)

function Get-WlhXPath {
    param([hashtable]$Source, [datetime]$Start, [datetime]$End)
    $ids = ($Source.Ids | ForEach-Object { "EventID=$_" }) -join ' or '
    $format = "yyyy-MM-ddTHH:mm:ss.fffZ"
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $time = @()
    if ($Start -gt [datetime]::MinValue) { $time += "@SystemTime>='" + $Start.ToUniversalTime().ToString($format, $culture) + "'" }
    if ($End -lt [datetime]::MaxValue) { $time += "@SystemTime<='" + $End.ToUniversalTime().ToString($format, $culture) + "'" }
    $system = "System[Provider[@Name='$($Source.Provider)'] and ($ids)"
    if ($time.Count) { $system += " and TimeCreated[$($time -join ' and ')]" }
    $system += ']'
    if ($Source.ContainsKey('Extra')) { return "*[$system and $($Source.Extra)]" }
    return "*[$system]"
}

function ConvertFrom-WlhXml {
    <# One event as a simple object. Data holds the named fields of the event. #>
    param([string]$Xml, [string]$Origin)
    $document = New-Object System.Xml.XmlDocument
    $document.XmlResolver = $null
    try { $document.LoadXml($Xml) }
    catch { $document.LoadXml(($Xml -replace '&#x?[0-9A-Fa-f]{1,2};', ' ' -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', ' ')) }

    $data = @{}
    $system = $null
    foreach ($part in $document.DocumentElement.ChildNodes) {
        if ($part.LocalName -eq 'System') { $system = $part }
        elseif ($part.LocalName -eq 'EventData') {
            $position = 0
            foreach ($item in $part.ChildNodes) {
                if ($item.NodeType -ne 'Element') { continue }
                $name = $item.GetAttribute('Name')
                if (-not $name) { $name = "Data$position" }
                $data[$name] = $item.InnerText
                $position++
            }
        }
        elseif ($part.LocalName -eq 'UserData') {
            foreach ($group in $part.ChildNodes) {
                foreach ($item in $group.ChildNodes) { if ($item.NodeType -eq 'Element') { $data[$item.LocalName] = $item.InnerText } }
            }
        }
    }
    $found = @{ Provider = ''; Id = 0; Time = [datetime]::MinValue; RecordId = ''; Computer = ''; Log = ''; UserSid = '' }
    foreach ($item in $system.ChildNodes) {
        switch ($item.LocalName) {
            'Provider' { $found.Provider = $item.GetAttribute('Name') }
            'EventID' { $found.Id = [int]$item.InnerText }
            'TimeCreated' {
                $found.Time = [datetime]::Parse($item.GetAttribute('SystemTime'), [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')
            }
            'EventRecordID' { $found.RecordId = $item.InnerText }
            'Computer' { $found.Computer = $item.InnerText }
            'Channel' { $found.Log = $item.InnerText }
            'Security' { $found.UserSid = $item.GetAttribute('UserID') }
        }
    }
    [pscustomobject]@{
        Time = $found.Time; Id = $found.Id; Provider = $found.Provider; Log = $found.Log; Computer = $found.Computer
        RecordId = $found.RecordId; UserSid = $found.UserSid; Origin = $Origin; Data = $data
    }
}

function Get-WlhErrorText {
    param([Exception]$Exception)
    while ($Exception.InnerException) { $Exception = $Exception.InnerException }
    if ($Exception -is [UnauthorizedAccessException]) { return 'ACCESS DENIED', 'Run PowerShell as administrator to read this log.' }
    if ($Exception.GetType().Name -eq 'EventLogNotFoundException') { return 'NOT PRESENT', 'This log does not exist on this computer.' }
    return 'ERROR', $Exception.Message.Trim()
}

function Read-WlhLog {
    <# Reads one live log or one .evtx file. Returns the events and a coverage line. #>
    param([string]$Name, [ValidateSet('LogName', 'FilePath')][string]$Kind, [hashtable[]]$Sources, [datetime]$Start, [datetime]$End, [int]$MaxEvents)

    $events = New-Object System.Collections.Generic.List[object]
    $coverage = [pscustomobject]@{ Log = $Name; Status = 'READ'; Events = 0; OldestEvent = $null; Note = ''; Sha256 = '' }
    $notes = @()
    $type = [System.Diagnostics.Eventing.Reader.PathType]$Kind
    $label = $Name
    if ($Kind -eq 'FilePath') { $label = Split-Path $Name -Leaf }

    try {
        $first = New-Object System.Diagnostics.Eventing.Reader.EventLogReader((New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Name, $type, '*')))
        try {
            $record = $first.ReadEvent()
            if ($record) { if ($record.TimeCreated) { $coverage.OldestEvent = $record.TimeCreated.ToUniversalTime() }; $record.Dispose() }
        }
        finally { $first.Dispose() }
        if ($Kind -eq 'FilePath') { $coverage.Sha256 = (Get-FileHash -LiteralPath $Name -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
    catch {
        $coverage.Status, $coverage.Note = Get-WlhErrorText $_.Exception
        return [pscustomobject]@{ Events = $events; Coverage = $coverage }
    }

    if (-not $coverage.OldestEvent) { $coverage.Status = 'EMPTY'; $notes += 'The log contains no events.' }
    elseif ($Start -gt [datetime]::MinValue -and $coverage.OldestEvent -gt $Start.ToUniversalTime()) {
        $coverage.Status = 'PARTIAL'
        $notes += "Older events are gone: this log only starts at $($coverage.OldestEvent.ToString('yyyy-MM-dd HH:mm')) UTC."
    }

    $unreadable = 0
    foreach ($source in $Sources) {
        $reader = $null
        try {
            $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Name, $type, (Get-WlhXPath $source $Start $End))
            $query.ReverseDirection = $true  # newest first, so a limit drops the oldest
            $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
            $count = 0
            while ($true) {
                try { $record = $reader.ReadEvent() }
                catch { $unreadable++; if ($unreadable -gt 50) { break }; continue }
                if (-not $record) { break }
                if ($count -ge $MaxEvents) {
                    $record.Dispose()
                    $coverage.Status = 'PARTIAL'
                    $notes += "More than $MaxEvents events for ID $($source.Ids -join ', '): only the newest were read. Use -MaxEvents or a shorter period."
                    break
                }
                try { $events.Add((ConvertFrom-WlhXml $record.ToXml() $label)); $count++ }
                catch { $unreadable++ }
                finally { $record.Dispose() }
                if ($count % 500 -eq 0) { Write-Progress -Activity "Reading $label" -Status "$($events.Count) events" }
            }
        }
        catch { $coverage.Status, $text = Get-WlhErrorText $_.Exception; $notes += $text }
        finally { if ($reader) { $reader.Dispose() } }
    }
    Write-Progress -Activity "Reading $label" -Completed
    if ($unreadable) { $coverage.Status = 'PARTIAL'; $notes += "$unreadable damaged events could not be read." }
    $coverage.Events = $events.Count
    $coverage.Note = ($notes | Select-Object -Unique) -join ' '
    [pscustomobject]@{ Events = $events; Coverage = $coverage }
}

function Get-WlhEvents {
    <# Everything the detections need, from the live computer or from files and folders. #>
    param([string[]]$Path, [datetime]$Start, [datetime]$End, [int]$MaxEvents)

    $results = @()
    if ($Path) {
        $files = foreach ($item in $Path) {
            if (-not (Test-Path -LiteralPath $item)) { throw "Not found: $item" }
            Get-ChildItem -LiteralPath $item -Recurse -File | Where-Object { $_.Extension -eq '.evtx' }
        }
        $files = @($files | Sort-Object FullName -Unique)
        if (-not $files.Count) { throw "No .evtx file found in: $($Path -join ', ')" }
        foreach ($file in $files) { $results += Read-WlhLog $file.FullName 'FilePath' $script:WlhSources $Start $End $MaxEvents }
    }
    else {
        foreach ($name in ($script:WlhSources | ForEach-Object { $_.Log } | Select-Object -Unique)) {
            $sources = @($script:WlhSources | Where-Object { $_.Log -eq $name })
            $result = Read-WlhLog $name 'LogName' $sources $Start $End $MaxEvents
            if ($result.Coverage.Status -eq 'NOT PRESENT' -and $sources[0].ContainsKey('Optional')) { $result.Coverage.Status = 'NOT INSTALLED'; $result.Coverage.Note = 'Optional. Sysmon would add detail about programs that ran.' }
            $results += $result
        }
    }

    # The same event can come from two copies of a log
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $events = New-Object System.Collections.Generic.List[object]
    foreach ($result in $results) {
        foreach ($e in $result.Events) { if ($seen.Add("$($e.Computer)|$($e.Log)|$($e.RecordId)|$($e.Time.Ticks)|$($e.Id)")) { $events.Add($e) } }
    }
    [pscustomobject]@{
        Events   = @($events | Sort-Object Time)
        Coverage = @($results | ForEach-Object { $_.Coverage })
    }
}

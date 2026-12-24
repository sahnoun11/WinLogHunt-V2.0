# Report.ps1 - console summary and HTML, CSV and JSON files.

function Get-Verdict {
    <# Never says "safe": only what was found and what was checked. #>
    param([object[]]$Findings, [object[]]$Coverage)
    $problems = @($Coverage | Where-Object { $_.Status -notin 'READ', 'NOT INSTALLED' }).Count
    if ($Findings.Count) { $text = "$($Findings.Count) finding(s) to review." } else { $text = 'Nothing suspicious found in what was read.' }
    if ($problems) { $text += " INCOMPLETE: $problems log(s) could not be fully read." }
    elseif (-not $Findings.Count) { $text += ' This does not prove that the computer is clean.' }
    return $text
}

function Show-WlhReport {
    param($Report)
    $colours = @{ Critical = 'Magenta'; High = 'Red'; Medium = 'Yellow'; Low = 'Gray' }
    Write-Host ''
    Write-Host 'What was checked' -ForegroundColor Cyan
    foreach ($line in $Report.Coverage) {
        $colour = 'Green'; if ($line.Status -in 'PARTIAL', 'EMPTY') { $colour = 'Yellow' } elseif ($line.Status -eq 'NOT INSTALLED') { $colour = 'DarkGray' } elseif ($line.Status -ne 'READ') { $colour = 'Red' }
        Write-Host ('  {0,-14}' -f $line.Status) -ForegroundColor $colour -NoNewline
        Write-Host ("{0} ({1} events) {2}" -f $line.Log, $line.Events, $line.Note)
    }
    foreach ($warning in $Report.Warnings) { Write-Host "  ! $warning" -ForegroundColor Yellow }
    Write-Host ''
    Write-Host 'Findings (times in UTC)' -ForegroundColor Cyan
    foreach ($f in $Report.Findings) {
        Write-Host ''
        Write-Host ("[{0}] {1}  ({2})" -f $f.Severity.ToUpperInvariant(), $f.Title, $f.Technique) -ForegroundColor $colours[$f.Severity]
        $time = $f.FirstSeen.ToString('yyyy-MM-dd HH:mm:ss'); if ($f.LastSeen -ne $f.FirstSeen) { $time += ' to ' + $f.LastSeen.ToString('yyyy-MM-dd HH:mm:ss') }
        Write-Host "  When:     $time   Events: $($f.Count) (ID $($f.EventIds))"
        Write-Host "  Computer: $($f.Computer)$(if ($f.Account) { "   Account: $($f.Account)" })$(if ($f.Source) { "   Source: $($f.Source)" })"
        $details = Remove-ControlCharacters $f.Details; if ($details.Length -gt 300) { $details = $details.Substring(0, 300) + '... (full text in the report)' }
        Write-Host "  Details:  $details"
        Write-Host "  Maybe OK: $($f.PossibleBenignReason)" -ForegroundColor DarkGray
        Write-Host "  Next:     $($f.NextStep)"
    }
    Write-Host ''
    Write-Host $Report.Verdict -ForegroundColor White
}

function Remove-ControlCharacters {
    param([string]$Text)
    return $Text -replace '[\x00-\x08\x0B-\x1F\x7F-\x9F]', ' '
}

function ConvertTo-SafeCsvValue {
    <# Text from a log can start with = + - @ and would run as a formula in Excel. #>
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm:ss') }
    $text = Remove-ControlCharacters ([string]$Value)
    if ($text -match '^\s*[=+\-@]') { return "'$text" }
    return $text
}

function Get-WlhHtml {
    param($Report)
    $e = { param($t) [Net.WebUtility]::HtmlEncode((Remove-ControlCharacters ([string]$t))) }
    $html = New-Object Text.StringBuilder
    [void]$html.Append(@'
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>WinLogHunt report</title><style>
body{font:15px/1.5 "Segoe UI",system-ui,sans-serif;margin:0;background:#f3f5f7;color:#17212b}header{background:#10283a;color:#fff;padding:24px 32px}
h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#c9d6df}main{max-width:1100px;margin:auto;padding:20px 32px}h2{font-size:18px;margin:28px 0 10px}
.verdict{font-size:17px;font-weight:600}.counts span{display:inline-block;margin:0 8px 0 0;padding:4px 12px;border-radius:14px;color:#fff;font-weight:600}
.Critical{background:#86198f}.High{background:#b91c1c}.Medium{background:#b45309}.Low{background:#4b5563}
article{background:#fff;border:1px solid #dde3e8;border-radius:8px;padding:14px 18px;margin:0 0 12px}article h3{margin:0 0 6px;font-size:16px}
.tag{font-size:12px;padding:2px 9px;border-radius:10px;color:#fff;margin-right:8px;vertical-align:2px}.t{color:#5b6773;font-weight:400}
dl{display:grid;grid-template-columns:130px 1fr;gap:3px 12px;margin:0}dt{color:#5b6773}dd{margin:0;overflow-wrap:anywhere}code{font:13px Consolas,monospace;white-space:pre-wrap}
table{border-collapse:collapse;width:100%;background:#fff}th,td{border:1px solid #dde3e8;padding:6px 10px;text-align:left;overflow-wrap:anywhere;vertical-align:top}th{background:#e8ecef}
.bad{color:#b91c1c;font-weight:600}.warn{color:#92400e;font-weight:600}.ok{color:#15803d;font-weight:600}
@media print{body{background:#fff}article{break-inside:avoid}}</style></head><body>
'@)
    $period = 'all events in the files'
    if ($Report.Start -gt [datetime]::MinValue) { $period = "$($Report.Start.ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) to $($Report.End.ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC" }
    [void]$html.Append("<header><h1>WinLogHunt $(& $e $Report.Version)</h1><p>Period: $(& $e $period) &middot; Created: $($Report.Created.ToString('yyyy-MM-dd HH:mm')) UTC &middot; All times are UTC</p></header><main>")
    [void]$html.Append("<h2>Result</h2><p class='verdict'>$(& $e $Report.Verdict)</p><p class='counts'>")
    foreach ($level in 'Critical', 'High', 'Medium', 'Low') { [void]$html.Append("<span class='$level'>$level $(@($Report.Findings | Where-Object { $_.Severity -eq $level }).Count)</span>") }
    [void]$html.Append('</p><h2>What was checked</h2><table><tr><th>Log</th><th>Status</th><th>Events used</th><th>Oldest event</th><th>Note</th></tr>')
    foreach ($line in $Report.Coverage) {
        $class = 'bad'; if ($line.Status -in 'READ', 'NOT INSTALLED') { $class = 'ok' } elseif ($line.Status -in 'PARTIAL', 'EMPTY') { $class = 'warn' }
        $oldest = ''; if ($line.OldestEvent) { $oldest = $line.OldestEvent.ToString('yyyy-MM-dd HH:mm') }
        $note = & $e $line.Note; if ($line.Sha256) { $note += " <code>SHA-256 $($line.Sha256)</code>" }
        [void]$html.Append("<tr><td>$(& $e $line.Log)</td><td class='$class'>$(& $e $line.Status)</td><td>$($line.Events)</td><td>$oldest</td><td>$note</td></tr>")
    }
    [void]$html.Append('</table>')
    if ($Report.Warnings.Count) { [void]$html.Append('<ul>'); foreach ($w in $Report.Warnings) { [void]$html.Append("<li class='warn'>$(& $e $w)</li>") }; [void]$html.Append('</ul>') }
    [void]$html.Append('<h2>Findings</h2>')
    if (-not $Report.Findings.Count) { [void]$html.Append('<p>None.</p>') }
    foreach ($f in $Report.Findings) {
        $time = $f.FirstSeen.ToString('yyyy-MM-dd HH:mm:ss'); if ($f.LastSeen -ne $f.FirstSeen) { $time += ' to ' + $f.LastSeen.ToString('yyyy-MM-dd HH:mm:ss') }
        [void]$html.Append("<article><h3><span class='tag $($f.Severity)'>$($f.Severity)</span>$(& $e $f.Title) <span class='t'>MITRE ATT&amp;CK $(& $e $f.Technique)</span></h3><dl><dt>When</dt><dd>$time</dd><dt>Computer</dt><dd>$(& $e $f.Computer)</dd>")
        if ($f.Account) { [void]$html.Append("<dt>Account</dt><dd>$(& $e $f.Account)</dd>") }
        if ($f.Source) { [void]$html.Append("<dt>Source</dt><dd>$(& $e $f.Source)</dd>") }
        [void]$html.Append("<dt>Details</dt><dd><code>$(& $e $f.Details)</code></dd><dt>Possible normal reason</dt><dd>$(& $e $f.PossibleBenignReason)</dd><dt>Next step</dt><dd>$(& $e $f.NextStep)</dd><dt>Evidence</dt><dd>$($f.Count) event(s), ID $(& $e $f.EventIds): $(& $e $f.Records)</dd></dl></article>")
    }
    [void]$html.Append("<p class='t'>Findings are leads, not proof. Check each one in the original logs.</p></main></body></html>")
    return $html.ToString()
}

function Save-WlhReport {
    param($Report, [string]$Folder)
    $null = New-Item -ItemType Directory -Path $Folder -Force
    $base = Join-Path (Resolve-Path -LiteralPath $Folder).ProviderPath ('WinLogHunt_' + $Report.Created.ToString('yyyyMMdd_HHmmss'))
    $utf8 = New-Object Text.UTF8Encoding($true)  # with a mark at the start, so Excel reads accents correctly
    [IO.File]::WriteAllText("$base.html", (Get-WlhHtml $Report), $utf8)

    $rows = foreach ($f in $Report.Findings) {
        $row = [ordered]@{}
        foreach ($p in $f.PSObject.Properties) { $row[$p.Name] = ConvertTo-SafeCsvValue $p.Value }
        [pscustomobject]$row
    }
    if ($rows) { [IO.File]::WriteAllText("$base.csv", (($rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n"), $utf8) }

    $iso = { param($t) if ($t -and $t -gt [datetime]::MinValue -and $t -lt [datetime]::MaxValue) { $t.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null } }
    $json = [ordered]@{
        tool = 'WinLogHunt'; version = $Report.Version; created = & $iso $Report.Created; start = & $iso $Report.Start; end = & $iso $Report.End
        verdict = $Report.Verdict; warnings = @($Report.Warnings)
        coverage = @($Report.Coverage | Select-Object Log, Status, Events, @{ n = 'OldestEvent'; e = { & $iso $_.OldestEvent } }, Note, Sha256)
        findings = @($Report.Findings | Select-Object Severity, Title, Technique, @{ n = 'FirstSeen'; e = { & $iso $_.FirstSeen } }, @{ n = 'LastSeen'; e = { & $iso $_.LastSeen } },
            Count, Computer, Account, Source, Details, PossibleBenignReason, NextStep, EventIds, Records, File)
    }
    [IO.File]::WriteAllText("$base.json", ($json | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    return "$base.html"
}

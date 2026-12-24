![WinLogHunt v2.0: Windows event log analysis, by Oussama Sahnoun](docs/banner.webp)

# WinLogHunt V2.0

**Finds signs of an attack in Windows event logs, and tells you what it could not check.**

[![tests](https://github.com/sahnoun11/WinLogHunt-V2.0/actions/workflows/tests.yml/badge.svg)](https://github.com/sahnoun11/WinLogHunt-V2.0/actions/workflows/tests.yml)
![PowerShell 5.1+](https://img.shields.io/badge/PowerShell-5.1%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

For blue teams and incident responders. It is a set of PowerShell scripts: nothing to install, nothing sent to the Internet, and it never changes the logs.

![Example report, made with invented data](docs/report.png)

## Start

Download the project (**Code > Download ZIP**), extract it, open PowerShell **as administrator** in the folder, then:

```powershell
# This computer, last 24 hours
powershell -ExecutionPolicy Bypass -File .\WinLogHunt.ps1 -Live

# This computer, last 3 days
powershell -ExecutionPolicy Bypass -File .\WinLogHunt.ps1 -Live -Hours 72

# Logs copied from another computer (.evtx files or a folder)
powershell -ExecutionPolicy Bypass -File .\WinLogHunt.ps1 -Path D:\Evidence\PC01\Logs
```

Without options, it shows a menu. Reports (HTML, CSV and JSON) are written to `WinLogHunt_Reports` in the current folder. When you work on evidence, use `-OutputFolder` to write them somewhere else.

`-ExecutionPolicy Bypass` applies to this one run only. Read a script before you run it, this one included.

| Option | Use |
|---|---|
| `-Hours`, `-Start`, `-End` | The period to check. For files, the default is everything. |
| `-MinSeverity High` | Hide lower findings |
| `-MaxEvents` | Limit per query (default 100,000). The report says when the limit was reached. |
| `-NoFiles`, `-PassThru` | No report files / return an object for your own scripts |

## What it finds

| Area | Findings | Events |
|---|---|---|
| Logons | Password guessing, password spraying, **a success after many failures**, Remote Desktop from the Internet | 4624, 4625, 4771, RDP 21/25 |
| Accounts | New account, account made administrator, new account made administrator within 24 hours | 4720, 4728, 4732, 4756 |
| Hiding traces | Logs cleared, auditing reduced, Defender turned off, Defender exclusions | 1102, 104, 4719, 5001, 5007, 5010, 5012 |
| Malware | Detections by Microsoft Defender | 1116 |
| Active Directory | Kerberoasting, AS-REP roasting, DCSync | 4769, 4768, 4662 |
| Commands | 23 rules: backups deleted, passwords read from memory, encoded PowerShell (decoded for you), downloads, abuse of Windows tools, and more | 4688, 4104, 7045, 4697, 4698, Sysmon 1 |

Each finding gives its MITRE ATT&CK technique, the account, the source, the record numbers, **a possible normal reason** and the next step.

The command rules are in [`rules/commands.json`](rules/commands.json). You can add your own without touching the code.

## What it does not do

- **A finding is a lead, not proof.** Administrators and security tools do some of the same things. Check the original log.
- **No finding does not mean the computer is clean.** The report shows which logs were unreadable, empty or too short.
- Windows does not record everything by default. For good results turn on *Audit Process Creation* **with the command line**, and *PowerShell Script Block Logging*. The report tells you when they seem to be missing.
- Active Directory findings need the Security log of a **domain controller**.
- The limits (for example 10 failed logons in 10 minutes) are at the top of [`lib/Detect.ps1`](lib/Detect.ps1). A slow, patient attack can stay below them.
- Reports contain names, addresses and commands from the logs, sometimes with passwords. Do not publish them.

## What changed since V1.0

[V1.0](https://github.com/sahnoun11/WinLogHunt-V1.0) listed every event with a known ID. V2.0 looks for behaviour instead.

| | V1.0 | V2.0 |
|---|---|---|
| A log cannot be read | Said "no events found" | Says ACCESS DENIED, and the result is marked INCOMPLETE |
| Nothing found | "You appear to be safe!" | "This does not prove that the computer is clean" |
| Log cleared (1102), scheduled task (4698), new process (4688) | In the database, but never searched | Checked |
| New service (7045), Defender events | Missing | Checked |
| Saved `.evtx` files | No | Yes, with their SHA-256 |
| Report | CSV | HTML, CSV and JSON |
| Tests | No | Yes, on every change |

## Tests

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```

They use invented events and change nothing. GitHub also runs `Run-LiveTest.ps1` on throw-away Windows Server 2022 and 2025 machines: it creates a real administrator account, clears a real log and checks that both are found. **Do not run that one on your own computer.**

## License

[MIT](LICENSE) - Oussama Sahnoun

### Home SOC Lab: Windows Logs and Sysmon

A home SOC lab for practicing log review, alert triage, and incident documentation using Windows Security logs and Sysmon telemetry.

### Overview
This project simulates two common SOC alerts in a controlled lab: repeated failed logins and encoded PowerShell execution. The activity was generated safely on a personal Windows system. No malware and no real organization data were used.

### Lab Setup
| Component | Detail |
|---|---|
| Host | Personal Windows laptop, shown as LAB-PC in this report |
| RAM | 16 GB |
| Virtualization | Oracle VirtualBox available |
| Telemetry | Sysmon 15.3, Microsoft Sysinternals |
| Logs | Windows Security log and Microsoft-Windows-Sysmon/Operational |

### Scenarios Tested
1. Repeated failed login attempts with a wrong password.
2. Harmless encoded PowerShell command that printed a lab test message.
3. Log search and triage using PowerShell Get-WinEvent.

### Results
| Time, Dec 14 2026 | Source | Event ID | Finding |
|---|---|---|---|
| 22:03:34 | Sysmon | 1 | powershell.exe started with -EncodedCommand |
| 22:03:51 | Windows Security | 4625 | Failed logon, bad password |
| 22:03:58 | Windows Security | 4625 | Failed logon, bad password |
| 22:04:01 | Windows Security | 4625 | Failed logon, bad password |

### Evidence
![Lab flow](images/lab-flow.png)

![Failed logon Event ID 4625](images/evidence-4625.png)

![Sysmon encoded PowerShell Event ID 1](images/evidence-sysmon-powershell.png)

Sensitive identifiers in screenshots are blurred irreversibly. Event IDs, times, logon type, failure reason, source, process name, and command pattern remain visible for analysis.

### Key Evidence
- Failed logon account: lab user account on LAB-PC
- Logon Type: 2, interactive
- Failure reason: unknown user name or bad password
- Sub Status: 0xC000006A, bad password
- Source address: ::1, local host
- Sysmon process: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
- Sysmon parent process: powershell.exe
- Command pattern: powershell.exe -EncodedCommand followed by Base64 text
- Decoded lab command printed a harmless SOC lab test message

### Triage Conclusion
In a real SOC, repeated 4625 events followed by encoded PowerShell would need investigation for brute force and suspicious script execution. In this lab, the activity was controlled and expected, so the verdict is benign simulated activity. The value of the project is the detection and documentation workflow.

### Detection Ideas
- Alert on 5 or more Event ID 4625 failures for one account in 10 minutes.
- Alert on Sysmon Event ID 1 where Image ends with powershell.exe and CommandLine contains -EncodedCommand, -enc, or -e.
- Correlate failed logons with a later successful logon, Event ID 4624.
- Check parent process, user, integrity level, and decoded command before escalation.

### MITRE ATT&CK Mapping
| Technique | ID | Lab Activity |
|---|---|---|
| Brute Force | T1110 | Repeated failed logon attempts |
| PowerShell | T1059.001 | Encoded PowerShell execution |
| Obfuscated Files or Information | T1027 | Base64 encoded command |

### Repository Structure
- README.md: project summary and results
- docs/incident-report.md: triage report
- docs/detection-queries.md: PowerShell log search queries
- evidence/README.md: evidence summary and privacy note
- images/: lab flow diagram and evidence screenshots

### Skills Demonstrated
- Windows Event Log analysis
- Sysmon telemetry review
- Alert triage and verdict writing
- Incident documentation
- MITRE ATT&CK mapping

### Author
Cybersecurity graduate focused on SOC operations, threat detection, GRC, and risk-based security awareness.

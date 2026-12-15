### Home SOC Lab: Windows Logs and Sysmon

A home SOC lab for practicing log review, alert triage, and incident documentation using Windows Security logs and Sysmon telemetry.

### Overview
This project simulates two common SOC alerts in a controlled lab: repeated failed logins and encoded PowerShell execution. The activity was generated safely on a personal Windows system. No malware and no real organization data were used.

### Why This Project Matters
A SOC analyst checks alerts, reads logs, decides whether activity is harmful or harmless, and documents the decision. This project shows that workflow with real Windows log evidence: activity was created safely, logs were searched, evidence was reviewed, and a clear verdict was written.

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

### Terminology in Simple Words
| Term | Simple Meaning |
|---|---|
| SOC | Security Operations Center. The team that monitors alerts and investigates suspicious activity. |
| Log | A record created by a computer when something happens, like a login attempt or a program starting. |
| Event ID | A number Windows gives to a type of event. Example: 4625 means failed login. |
| Sysmon | A Microsoft tool that records detailed computer activity, such as which program started and how it started. |
| Telemetry | Activity data collected from a system for security monitoring. |
| Triage | Checking an alert and deciding if it is harmful, harmless, or needs escalation. |
| PowerShell | A Windows command tool used by administrators. Attackers also misuse it, so SOC teams monitor it closely. |
| EncodedCommand | A PowerShell option that runs a command hidden in encoded text. It needs review because the real command is not visible directly. |
| Logon Type 2 | Interactive login. The login attempt happened at the computer itself, not through remote desktop. |
| Source ::1 | Local host. The activity came from the same computer, not from the internet. |
| MITRE ATT&CK | A public knowledge base that names attacker techniques, such as brute force and PowerShell misuse. |

### Results
| Time, Dec 14 2026 | Source | Event ID | Finding |
|---|---|---|---|
| 22:03:34 | Sysmon | 1 | powershell.exe started with -EncodedCommand |
| 22:03:51 | Windows Security | 4625 | Failed logon, bad password |
| 22:03:58 | Windows Security | 4625 | Failed logon, bad password |
| 22:04:01 | Windows Security | 4625 | Failed logon, bad password |

### Evidence

#### Figure 1. Lab Flow Diagram
![Lab flow](images/lab-flow.png)

Caption: End-to-end lab workflow, from controlled activity to incident report.

What to see: Five steps are shown in order: controlled activity, Windows Logs and Sysmon, log search, triage, and incident report.

What it means: The lab was not only about creating alerts. It followed the same basic flow used in SOC work: generate or receive activity, collect logs, search evidence, triage the alert, and document the result.

Why it matters: Hiring managers can quickly understand the project flow before reading technical details.

#### Figure 2. Failed Logon Evidence, Event ID 4625
![Failed logon Event ID 4625](images/evidence-4625.png)

Caption: Windows Security Event ID 4625 showing a failed login attempt caused by a bad password.

What to see: Event ID 4625, Logon Type 2, failure reason "Unknown user name or bad password", Sub Status 0xC000006A, and source address ::1.

What it means: Someone or something tried to log in with a wrong password. Logon Type 2 means the attempt was interactive, at the computer. Source ::1 means the attempt came from the same computer, not from an outside attacker.

Why it matters: Repeated failed logins can indicate brute force, password guessing, or a user typing the wrong password. A SOC analyst checks count, time pattern, source, account, and whether a successful login followed.

Privacy note: Sensitive identifiers such as account name, domain, security ID, logon ID, and workstation name are blurred irreversibly. The proof fields needed for analysis remain visible.

#### Figure 3. Sysmon Encoded PowerShell Evidence, Event ID 1
![Sysmon encoded PowerShell Event ID 1](images/evidence-sysmon-powershell.png)

Caption: Sysmon Event ID 1 showing powershell.exe started with an encoded command.

What to see: Sysmon Event ID 1, process powershell.exe, command pattern -EncodedCommand, and parent process powershell.exe.

What it means: PowerShell ran a command in encoded form. In this lab, the decoded command only printed a harmless test message. In a real environment, encoded PowerShell must be decoded and reviewed because attackers use encoding to hide malicious commands.

Why it matters: SOC teams monitor encoded PowerShell because it is a common technique for hiding activity. The analyst must check the decoded command, parent process, user, time, and related alerts before deciding the verdict.

Privacy note: Sensitive identifiers such as user name, computer name, GUIDs, logon ID, hashes, and encoded payload are blurred irreversibly. The process name and command pattern remain visible for analysis.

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
- README.md: project summary, terminology, evidence captions, and results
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
- Clear technical communication for technical and non-technical readers

### Author
Cybersecurity graduate focused on SOC operations, threat detection, GRC, and risk-based security awareness.

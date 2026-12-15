### Incident Report: Failed Logins and Encoded PowerShell

### Summary
On Dec 14, 2026, a controlled home SOC lab generated repeated failed login attempts and a harmless encoded PowerShell command. Windows Security logs and Sysmon telemetry were reviewed to practice SOC triage.

### Timeline
| Time | Event | Interpretation |
|---|---|---|
| 22:03:34 | Sysmon Event ID 1, powershell.exe with -EncodedCommand | Suspicious script pattern requiring review |
| 22:03:51 | Security Event ID 4625 | Failed logon, bad password |
| 22:03:58 | Security Event ID 4625 | Repeated failed logon |
| 22:04:01 | Security Event ID 4625 | Repeated failed logon |

### Findings
- Host is shown as LAB-PC to avoid publishing personal device identifiers.
- Failed logons used Logon Type 2, interactive logon.
- Sub Status 0xC000006A indicates a bad password.
- Source address ::1 shows the activity came from the local host.
- Sysmon showed PowerShell as both process and parent process.
- The encoded command decoded to a harmless lab test message.

### Verdict
Benign simulated activity in a controlled lab. In production, the same pattern should be investigated as possible brute force and suspicious PowerShell execution until the user and business reason are confirmed.

### Response Steps for Production
1. Confirm with the user whether the logon attempts and script were expected.
2. Check for successful logon after failures, Event ID 4624.
3. Review parent process, command line, file hashes, and network connections.
4. Isolate the host if activity is unauthorized.
5. Reset the account password and review MFA if compromise is suspected.
6. Document timeline, evidence, verdict, and lessons learned.

### Lessons Learned
- Event ID 4625 is useful only with context: account, logon type, source, sub status, and count.
- Sysmon Event ID 1 gives process and parent process detail that basic logs may miss.
- Encoded PowerShell is not always malicious, but it must be decoded and explained.

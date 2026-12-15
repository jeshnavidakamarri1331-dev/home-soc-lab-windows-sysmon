### Detection Queries

### Failed Logins, Last 30 Minutes
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddMinutes(-30)} |
  Select-Object TimeCreated, Id, ProviderName |
  Format-Table -AutoSize
```

### Encoded PowerShell in Sysmon
```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=(Get-Date).AddMinutes(-30)} |
  Where-Object {$_.Message -like '*EncodedCommand*'} |
  Select-Object TimeCreated, Id, ProviderName, Message |
  Format-List
```

### Successful Logon After Failures
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=(Get-Date).AddMinutes(-30)} |
  Select-Object TimeCreated, Id, ProviderName |
  Format-Table -AutoSize
```

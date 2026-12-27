<#
.SYNOPSIS
Removes the ssh-mcp check-in agent: service, binary, configuration, state,
firewall rule, Event Log Readers membership, read grants (task files, IIS
configuration, WMI subscriptions), self-update task. Revoke the agent on the
server too. Tested in CI on Windows Server 2022 and 2025.
#>
# WMI subscriptions (autoruns): one Enable Account (read) entry for the
# service SID on root\subscription. Authenticated Users already have it, but
# a write-restricted token must also match its own service SID.
function Set-WmiSubscriptionRead([string] $sid, [bool] $on) {
  $ss = [wmiclass]'\\.\root\subscription:__SystemSecurity'
  $h = [wmiclass]'\\.\root\cimv2:Win32_SecurityDescriptorHelper'
  $sddl = $h.BinarySDToSDDL($ss.GetSD().SD).SDDL
  $ace = "(A;;CC;;;$sid)"
  $new = $sddl.Replace($ace, '')
  if ($on) { $new = $new -replace '^(O:[^G]*G:[^D]*D:[^(]*)', "`$1$ace" }
  if ($new -ne $sddl) {
    $r = $ss.SetSD($h.SDDLToBinarySD($new).BinarySD).ReturnValue
    if ($r -ne 0) { throw "could not set the security of root\subscription: $r" }
  }
}
$ErrorActionPreference = 'Continue'
$name = 'ssh-mcp-agent'
# The service SID is derived from the name: it can be removed after the
# service is gone.
try {
  $sid = (New-Object System.Security.Principal.NTAccount("NT SERVICE\$name")).Translate([System.Security.Principal.SecurityIdentifier]).Value
  Set-WmiSubscriptionRead $sid $false
} catch { Write-Warning "WMI read grant: $_" }
if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
  Stop-Service $name -ErrorAction SilentlyContinue
  & sc.exe delete $name | Out-Null
}
$elr = Get-LocalGroup -SID 'S-1-5-32-573' -ErrorAction SilentlyContinue
if ($elr) { Remove-LocalGroupMember -Group $elr -Member "NT SERVICE\$name" -ErrorAction SilentlyContinue }
$eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
foreach ($d in 'System32\Tasks', 'System32\inetsrv\config') {
  $p = Join-Path $env:windir $d
  if (Test-Path -LiteralPath $p) { & icacls $p /remove:g "NT SERVICE\$name" /T /C /Q *> $null }
}
$ErrorActionPreference = $eap
Get-NetFirewallRule -DisplayName 'ssh-mcp-agent: no inbound' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-ScheduledTask -TaskName 'ssh-mcp-agent-update' -TaskPath '\ssh-mcp\' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
foreach ($f in Get-ChildItem -Force -ErrorAction SilentlyContinue (Join-Path $env:ProgramFiles 'ssh-mcp') | Where-Object { $_.Name -like 'ssh-mcp-agent.exe*' -or $_.Name -like '.ssh-mcp-agent-new-*' }) {
  Remove-Item -Force -ErrorAction SilentlyContinue $f.FullName
}
foreach ($f in 'agent.json', 'agent-ca.pem', 'ssh-mcp-ca.pub', 'agent-release.pub', 'windows-policy.json', 'agent.disabled') { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path 'C:\ProgramData\ssh-mcp' $f) }
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue 'C:\ProgramData\ssh-mcp-agent'
Write-Host 'ssh-mcp-agent removed.'

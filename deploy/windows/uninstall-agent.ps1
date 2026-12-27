<#
.SYNOPSIS
Removes the ssh-mcp check-in agent: service, binary, configuration, state,
firewall rule, Event Log Readers membership, read grants (task files, IIS
configuration, WMI subscriptions). Revoke the agent on the server too. NEEDS MANUAL TEST.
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
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $env:ProgramFiles 'ssh-mcp\ssh-mcp-agent.exe')
foreach ($f in 'agent.json', 'agent-ca.pem', 'ssh-mcp-ca.pub', 'windows-policy.json', 'agent.disabled') { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path 'C:\ProgramData\ssh-mcp' $f) }
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue 'C:\ProgramData\ssh-mcp-agent'
Write-Host 'ssh-mcp-agent removed.'

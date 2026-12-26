<#
.SYNOPSIS
Removes the ssh-mcp check-in agent: service, binary, configuration, state,
firewall rule, Event Log Readers membership. Revoke the agent on the server too. NEEDS MANUAL TEST.
#>
$ErrorActionPreference = 'Continue'
$name = 'ssh-mcp-agent'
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

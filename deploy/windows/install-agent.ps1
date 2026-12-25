<#
.SYNOPSIS
Installs the ssh-mcp check-in agent as a Windows service. Run elevated
(Administrators), for example through SSM Run Command. It opens no port.

.DESCRIPTION
The service runs as its own virtual account (NT SERVICE\ssh-mcp-agent),
with a restricted service SID and only SeChangeNotifyPrivilege. Its
configuration (the host's floor) is writable only by Administrators and
SYSTEM; its state directory only by the service. An inbound firewall rule
blocks the binary outright. The Windows agent runs a subset of the tools in
Go (host_overview, ps, list_dir, read_file, tail_file): no PowerShell, no
process is started. The server keeps Windows hosts on the SSM document
route until this catalog covers the Windows tools.

NEEDS MANUAL TEST on a real Windows Server host before use.

.EXAMPLE
.\install-agent.ps1 -AgentExe .\ssh-mcp-agent.exe -AgentSha256 <hex> `
  -ServerUrl https://ssh-mcp.example.internal:8445 -ServerCaFile .\agent-ca.pem `
  -SshCaFile .\ssh-mcp-ca.pub -HostId i-0123456789abcdef0 -JoinToken smja_...
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $AgentExe,
  [Parameter(Mandatory)] [string] $AgentSha256,
  [Parameter(Mandatory)] [string] $ServerUrl,
  [Parameter(Mandatory)] [string] $ServerCaFile,
  [Parameter(Mandatory)] [string] $SshCaFile,
  [Parameter(Mandatory)] [string] $HostId,
  [string] $JoinToken = '',
  [string] $Proxy = '',
  [ValidateSet('auto', 'ec2', 'none')] [string] $Identity = 'auto'
)
$ErrorActionPreference = 'Stop'
$name = 'ssh-mcp-agent'
$bin  = Join-Path $env:ProgramFiles 'ssh-mcp\ssh-mcp-agent.exe'
$conf = 'C:\ProgramData\ssh-mcp'
$state = 'C:\ProgramData\ssh-mcp-agent'
$account = "NT SERVICE\$name"

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run elevated' }
if ($ServerUrl -notmatch '^https://[^/]+(/)?$') { throw 'ServerUrl must be https://host:port' }

Write-Host '==> binary'
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $AgentExe).Hash.ToLowerInvariant()
if ($hash -ne $AgentSha256.ToLowerInvariant()) { throw "agent checksum mismatch ($hash)" }
New-Item -ItemType Directory -Force -Path (Split-Path $bin) | Out-Null
Copy-Item -LiteralPath $AgentExe -Destination $bin -Force

function Set-Acl-Exact([string] $path, [string[]] $grants) {
  # Owner Administrators, inheritance off, exactly the listed grants.
  & icacls.exe $path /inheritance:r /setowner '*S-1-5-32-544' | Out-Null
  & icacls.exe $path /remove:g '*S-1-1-0' '*S-1-5-11' '*S-1-5-32-545' | Out-Null
  foreach ($g in $grants) { & icacls.exe $path /grant:r $g | Out-Null }
  if ($LASTEXITCODE -ne 0) { throw "icacls failed on $path" }
}

Write-Host '==> configuration (Administrators and SYSTEM write; the service reads)'
New-Item -ItemType Directory -Force -Path $conf | Out-Null
Set-Acl-Exact $conf @('*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', "${account}:(OI)(CI)RX")
Copy-Item -LiteralPath $ServerCaFile -Destination (Join-Path $conf 'agent-ca.pem') -Force
Copy-Item -LiteralPath $SshCaFile -Destination (Join-Path $conf 'ssh-mcp-ca.pub') -Force
$cfg = [ordered]@{
  server = $ServerUrl; server_ca = (Join-Path $conf 'agent-ca.pem'); host = $HostId; state_dir = $state
  identity = $Identity; incident_mode = $false; memory_capture = $false; journal = @{ enabled = $false }
}
if ($Proxy) { $cfg.proxy = $Proxy }
$cfg | ConvertTo-Json | Set-Content -Encoding ascii -LiteralPath (Join-Path $conf 'agent.json')

Write-Host '==> service (virtual account, restricted SID, one privilege)'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { Stop-Service $name -ErrorAction SilentlyContinue; & sc.exe delete $name | Out-Null; Start-Sleep 2 }
& sc.exe create $name binPath= "`"$bin`" run -config `"$conf\agent.json`"" start= delayed-auto obj= $account DisplayName= 'ssh-mcp check-in agent (read-only, outbound only)' | Out-Null
& sc.exe sidtype $name restricted | Out-Null
& sc.exe privs $name SeChangeNotifyPrivilege | Out-Null
# Exit code 3 (stopped, disabled or revoked) must not bring it back: restart
# only on crashes, three times, then stay down.
& sc.exe failure $name reset= 86400 actions= restart/15000/restart/60000// | Out-Null
& sc.exe failureflag $name 0 | Out-Null

Write-Host '==> state directory (the service only)'
New-Item -ItemType Directory -Force -Path $state | Out-Null
Set-Acl-Exact $state @('*S-1-5-18:(OI)(CI)F', "${account}:(OI)(CI)M")
if ($JoinToken) { Set-Content -Encoding ascii -NoNewline -LiteralPath (Join-Path $state 'join-token') -Value $JoinToken }

Write-Host '==> firewall: no inbound for the agent binary'
Get-NetFirewallRule -DisplayName 'ssh-mcp-agent: no inbound' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'ssh-mcp-agent: no inbound' -Direction Inbound -Program $bin -Action Block | Out-Null

& $bin check -config "$conf\agent.json"
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $conf 'agent.disabled')
Start-Service $name
Write-Host "Done. Kill switch: New-Item $conf\agent.disabled; Stop-Service $name"

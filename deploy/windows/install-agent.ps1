<#
.SYNOPSIS
Installs the ssh-mcp check-in agent as a Windows service. Run elevated
(Administrators), for example through SSM Run Command. It opens no port.

.DESCRIPTION
The service runs as its own virtual account (NT SERVICE\ssh-mcp-agent),
with a restricted service SID and only SeChangeNotifyPrivilege. Its
configuration (the host's floor) is writable only by Administrators and
SYSTEM; its state directory only by the service. An inbound firewall rule
blocks the binary outright. The Windows agent runs the Windows tools in Go
through Win32 and COM calls (see docs/agent.md): no PowerShell, no process is
started, WMI only for three fixed subscription queries. incident_snapshot runs
only when -IncidentMode allows it.

The account is added to the built-in Event Log Readers group (by SID,
S-1-5-32-573), so event_log can read the Security channel (logons,
process creation). -NoEventLogReaders leaves it out: event_log then reads
System, Application and the other channels open to every user.

The account is granted read on the task definitions (%windir%\System32\Tasks),
so scheduled_tasks can list them: the Task Scheduler service refuses
write-restricted callers. Files Windows protects keep their own ACL and are
reported unreadable. -NoTaskRead leaves the grant out (and removes one an
earlier install made): scheduled_tasks then reports the gap.

When IIS is installed, the account is granted read on its configuration
(%windir%\System32\inetsrv\config), so iis_overview can list sites,
bindings, paths and app pools. Secrets there are encrypted with a key only
Administrators and SYSTEM can use, and the agent never prints a password
attribute. -NoIISConfig leaves the grant out. Install IIS first, or run the
installer again after.

The account gets read (Enable Account) on the WMI namespace
root\subscription, so autoruns lists WMI event subscriptions: every signed-in
account has it already, but the agent's write-restricted token needs an
entry for its own service SID. -NoWMIRead leaves it out (and removes one an
earlier install made).

-IncidentMode lets this host run incident_snapshot when the server's
incident mode grants it (the host's floor wins: without the switch the
agent refuses). Off by default, as on Linux.

-ReleaseKeyFile turns on self-update from releases signed offline with that
Ed25519 key (ssh-mcp agent-release). The agent's account only parks a verified
offer in its state directory; a scheduled task running as SYSTEM
(\ssh-mcp\ssh-mcp-agent-update, hourly) checks it again, refuses downgrades,
checks the SHA-256, keeps the running binary as ssh-mcp-agent.exe.prev,
restarts the service, and rolls back unless the new version sends a
heartbeat within two minutes. Without the switch there is no self-update
(and a task an earlier install made is removed).

Tested on Windows 11 (ARM64), and in CI on Windows Server 2022 and 2025
(testbed/windows/service-check.ps1).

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
  [ValidateSet('auto', 'ec2', 'gcp', 'none')] [string] $Identity = 'auto',
  [switch] $NoEventLogReaders,
  [switch] $NoTaskRead,
  [switch] $NoIISConfig,
  [switch] $NoWMIRead,
  [switch] $IncidentMode,
  [string] $ReleaseKeyFile = ''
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

function Invoke-Icacls([string] $path, [string[]] $icaclsArgs) {
  $out = & icacls.exe $path @icaclsArgs 2>&1
  if ($LASTEXITCODE -ne 0) { throw "icacls $($icaclsArgs -join ' ') failed on ${path}: $out" }
}

function Set-Acl-Exact([string] $path, [string[]] $grants) {
  # Owner Administrators, inheritance off, exactly the listed grants. icacls
  # takes one operation per call (/setowner cannot share a call with
  # /inheritance), and every call is checked.
  Invoke-Icacls $path @('/setowner', '*S-1-5-32-544')
  Invoke-Icacls $path @('/inheritance:r')
  foreach ($g in $grants) { Invoke-Icacls $path @('/grant:r', $g) }
  Invoke-Icacls $path @('/remove:g', '*S-1-1-0', '*S-1-5-11', '*S-1-5-32-545')
}

Write-Host '==> service (virtual account, restricted SID, one privilege)'
# Created first: the virtual account NT SERVICE\ssh-mcp-agent exists only
# once its service does, and the ACLs below grant to it.
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { Stop-Service $name -ErrorAction SilentlyContinue; & sc.exe delete $name | Out-Null; Start-Sleep 2 }
# New-Service, not sc.exe create: Windows PowerShell 5.1 drops the embedded
# quotes of a native argument, which splits a binPath under Program Files.
New-Service -Name $name -BinaryPathName "`"$bin`" run -config `"$conf\agent.json`"" `
  -DisplayName 'ssh-mcp check-in agent (read-only, outbound only)' -StartupType Automatic | Out-Null
& sc.exe config $name obj= $account start= delayed-auto | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc.exe config $name failed" }
& sc.exe sidtype $name restricted | Out-Null
& sc.exe privs $name SeChangeNotifyPrivilege | Out-Null
# Exit code 3 (stopped, disabled or revoked) must not bring it back: restart
# only on crashes, three times, then stay down.
& sc.exe failure $name reset= 86400 actions= restart/15000/restart/60000// | Out-Null
& sc.exe failureflag $name 0 | Out-Null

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

# Event Log Readers by SID: the group's name depends on the language.
$elr = Get-LocalGroup -SID 'S-1-5-32-573'
if ($NoEventLogReaders) {
  Remove-LocalGroupMember -Group $elr -Member $account -ErrorAction SilentlyContinue
} else {
  Write-Host "==> $account joins $($elr.Name) (reads the Security event log)"
  try { Add-LocalGroupMember -Group $elr -Member $account -ErrorAction Stop }
  catch [Microsoft.PowerShell.Commands.MemberExistsException] { }
}

# Read on the task definitions. icacls reports the files Windows protects
# (owned by TrustedInstaller) on stderr and carries on (/C): those stay
# unreadable, and scheduled_tasks says so.
$tasks = Join-Path $env:windir 'System32\Tasks'
$eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
if ($NoTaskRead) {
  & icacls $tasks /remove:g $account /T /C /Q *> $null
} else {
  Write-Host "==> $account reads the task definitions in $tasks"
  & icacls $tasks /grant "${account}:(OI)(CI)(RX)" /C /Q *> $null
}
$iis = Join-Path $env:windir 'System32\inetsrv\config'
if (Test-Path -LiteralPath (Join-Path $iis 'applicationHost.config')) {
  if ($NoIISConfig) {
    & icacls $iis /remove:g $account /T /C /Q *> $null
  } else {
    Write-Host "==> $account reads the IIS configuration in $iis"
    & icacls $iis /grant "${account}:(OI)(CI)(RX)" /C /Q *> $null
  }
}
$ErrorActionPreference = $eap
$sid = (New-Object System.Security.Principal.NTAccount($account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
if (-not $NoWMIRead) { Write-Host "==> $account reads WMI event subscriptions (root\subscription)" }
Set-WmiSubscriptionRead $sid (-not $NoWMIRead)
if (-not $NoTaskRead -and -not ((& icacls $tasks) -match [regex]::Escape($account))) { throw "could not grant read on $tasks" }

Write-Host '==> configuration (Administrators and SYSTEM write; the service reads)'
New-Item -ItemType Directory -Force -Path $conf | Out-Null
Set-Acl-Exact $conf @('*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', "${account}:(OI)(CI)RX")
Copy-Item -LiteralPath $ServerCaFile -Destination (Join-Path $conf 'agent-ca.pem') -Force
Copy-Item -LiteralPath $SshCaFile -Destination (Join-Path $conf 'ssh-mcp-ca.pub') -Force
$releasePub = Join-Path $conf 'agent-release.pub'
if ($ReleaseKeyFile) { Copy-Item -LiteralPath $ReleaseKeyFile -Destination $releasePub -Force } else { Remove-Item -Force -ErrorAction SilentlyContinue $releasePub }
$cfg = [ordered]@{
  server = $ServerUrl; server_ca = (Join-Path $conf 'agent-ca.pem'); host = $HostId; state_dir = $state
  identity = $Identity; incident_mode = [bool]$IncidentMode; memory_capture = $false; journal = @{ enabled = $false }
}
if ($Proxy) { $cfg.proxy = $Proxy }
if ($ReleaseKeyFile) { $cfg.release_key = $releasePub }
$cfg | ConvertTo-Json | Set-Content -Encoding ascii -LiteralPath (Join-Path $conf 'agent.json')

Write-Host '==> state directory (the service only)'
New-Item -ItemType Directory -Force -Path $state | Out-Null
# Administrators own the directory, so they may rewrite its DACL even after
# an earlier run closed it: open it to them for the token, then close it.
# The agent deletes the token once used.
Invoke-Icacls $state @('/grant:r', '*S-1-5-32-544:(OI)(CI)F')
if ($JoinToken) { Set-Content -Encoding ascii -NoNewline -LiteralPath (Join-Path $state 'join-token') -Value $JoinToken }
Set-Acl-Exact $state @('*S-1-5-18:(OI)(CI)F', "${account}:(OI)(CI)M")
Invoke-Icacls $state @('/remove:g', '*S-1-5-32-544')

Write-Host '==> firewall: no inbound for the agent binary'
Get-NetFirewallRule -DisplayName 'ssh-mcp-agent: no inbound' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'ssh-mcp-agent: no inbound' -Direction Inbound -Program $bin -Action Block | Out-Null

Write-Host '==> self-update (SYSTEM scheduled task, signed releases only)'
$taskName = 'ssh-mcp-agent-update'; $taskPath = '\ssh-mcp\'
Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
if ($ReleaseKeyFile) {
  $action = New-ScheduledTaskAction -Execute $bin -Argument "update -config `"$conf\agent.json`""
  $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) -RepetitionInterval (New-TimeSpan -Hours 1) -RandomDelay (New-TimeSpan -Minutes 10)
  $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -MultipleInstances IgnoreNew -StartWhenAvailable
  Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'Applies a signed ssh-mcp-agent release the agent parked; rolls back unless it checks in.' | Out-Null
}

& $bin check -config "$conf\agent.json"
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $conf 'agent.disabled')
Start-Service $name
Write-Host "Done. Kill switch: New-Item $conf\agent.disabled; Stop-Service $name"

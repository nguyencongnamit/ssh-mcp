<#
.SYNOPSIS
Installs the Windows agent with the real installer, runs every tool under the
agent's own service account (testbed/windows/svcprobe in place of the agent
binary, same service, same SID, same grants), then uninstalls and checks
that every grant is gone. CI runs it on Windows Server; it changes the
machine it runs on, so run it only on a throwaway host.
#>
param([Parameter(Mandatory)] [string] $Work)
$ErrorActionPreference = 'Stop'
$name = 'ssh-mcp-agent'; $account = "NT SERVICE\$name"
$failures = New-Object System.Collections.ArrayList
function Expect([string] $what, [bool] $ok) {
  if ($ok) { Write-Host "pass $what" } else { Write-Host "FAIL $what"; [void]$failures.Add($what) }
}
function Get-WmiSddl {
  $h = [wmiclass]'\\.\root\cimv2:Win32_SecurityDescriptorHelper'
  return $h.BinarySDToSDDL(([wmiclass]'\\.\root\subscription:__SystemSecurity').GetSD().SD).SDDL
}
function Test-Grant([string] $path) { return [bool]((& icacls.exe $path) -match [regex]::Escape($account)) }

New-Item -ItemType Directory -Force -Path $Work | Out-Null
go build -trimpath -o "$Work\ssh-mcp-agent.exe" ./cmd/ssh-mcp-agent
if ($LASTEXITCODE -ne 0) { throw 'build agent' }
go build -trimpath -o "$Work\svcprobe.exe" ./testbed/windows/svcprobe
if ($LASTEXITCODE -ne 0) { throw 'build svcprobe' }
& "$Work\svcprobe.exe" gen $Work
if ($LASTEXITCODE -ne 0) { throw 'svcprobe gen' }

Write-Host '== install'
$sha = (Get-FileHash -Algorithm SHA256 "$Work\ssh-mcp-agent.exe").Hash
try {
  & .\deploy\windows\install-agent.ps1 -AgentExe "$Work\ssh-mcp-agent.exe" -AgentSha256 $sha -ServerUrl 'https://127.0.0.1:9' `
    -ServerCaFile "$Work\agent-ca.pem" -SshCaFile "$Work\ssh-mcp-ca.pub" -HostId 'i-0c1c1c1c1c1c1c1c1' -Identity none -IncidentMode -ReleaseKeyFile "$Work\release.pub"
} catch {
  # No server answers here: only the final Start-Service may fail.
  if ("$_" -notmatch 'service') { throw }
  Write-Host "install: $_ (expected: no server)"
}
$sid = (New-Object System.Security.Principal.NTAccount($account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
$iis = Join-Path $env:windir 'System32\inetsrv\config'
Expect 'service SID is restricted' ((& sc.exe qsidtype $name | Out-String) -match 'RESTRICTED')
Expect 'service runs as its virtual account' ((Get-CimInstance Win32_Service -Filter "Name='$name'").StartName -eq $account)
Expect 'Event Log Readers member' ([bool](Get-LocalGroupMember -SID 'S-1-5-32-573' | Where-Object { $_.SID.Value -eq $sid }))
Expect 'task definitions grant' (Test-Grant (Join-Path $env:windir 'System32\Tasks'))
Expect 'IIS configuration grant' (Test-Grant $iis)
Expect 'WMI subscription grant' ((Get-WmiSddl).Contains("(A;;CC;;;$sid)"))
Expect 'incident_mode in the config' ((Get-Content -Raw 'C:\ProgramData\ssh-mcp\agent.json' | ConvertFrom-Json).incident_mode -eq $true)
$task = Get-ScheduledTask -TaskName 'ssh-mcp-agent-update' -TaskPath '\ssh-mcp\' -ErrorAction SilentlyContinue
Expect 'self-update task registered as SYSTEM' ($task -and $task.Principal.UserId -match 'SYSTEM|S-1-5-18')
Expect 'release_key in the config' ((Get-Content -Raw 'C:\ProgramData\ssh-mcp\agent.json' | ConvertFrom-Json).release_key -like '*agent-release.pub')
# The updater as SYSTEM, with nothing parked: loads the key and exits 0.
Start-ScheduledTask -TaskName 'ssh-mcp-agent-update' -TaskPath '\ssh-mcp\'
$deadline = (Get-Date).AddMinutes(2)
do { Start-Sleep 2; $ti = Get-ScheduledTaskInfo -TaskName 'ssh-mcp-agent-update' -TaskPath '\ssh-mcp\' } while (($ti.LastTaskResult -eq 267009 -or $ti.LastTaskResult -eq 267011) -and (Get-Date) -lt $deadline)
Expect "self-update task runs as SYSTEM and exits 0 ($($ti.LastTaskResult))" ($ti.LastTaskResult -eq 0)
# The agent's own account cannot run the updater's job: it cannot write its binary.
Expect 'agent account cannot write the binary folder' (-not ((& icacls.exe (Join-Path $env:ProgramFiles 'ssh-mcp')) -match ([regex]::Escape($account) + ':.*\((F|M|W)')))
# Installing twice keeps one WMI entry.
$n = ([regex]::Matches((Get-WmiSddl), [regex]::Escape($sid))).Count
Expect "one WMI entry for the service SID ($n)" ($n -eq 1)

Write-Host '== tools under the service account'
Stop-Service $name -Force -ErrorAction SilentlyContinue
$probe = Join-Path $env:ProgramFiles 'ssh-mcp\svcprobe.exe'
Copy-Item -Force "$Work\svcprobe.exe" $probe
& sc.exe config $name binPath= "`"$probe`"" | Out-Null
$out = 'C:\svcprobe-out'
New-Item -ItemType Directory -Force -Path $out | Out-Null
& icacls.exe $out /grant "${account}:(OI)(CI)M" | Out-Null
Start-Service $name -ErrorAction SilentlyContinue
$deadline = (Get-Date).AddMinutes(10)
while ((Get-Service $name).Status -ne 'Stopped' -and (Get-Date) -lt $deadline) { Start-Sleep 2 }
if (Test-Path "$out\result.txt") {
  $r = Get-Content "$out\result.txt"
  $r | ForEach-Object { Write-Host "  $_" }
  Expect 'every tool under the service account' ($r[-1] -eq 'ok')
} else {
  Expect 'svcprobe wrote its result' $false
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-15) } -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  SCM $($_.Id): $($_.Message)" }
}
if (Test-Path "$out\SUMMARY.txt") { Write-Host '== snapshot summary'; Get-Content "$out\SUMMARY.txt" | Select-Object -First 40 | ForEach-Object { Write-Host "  $_" } }

Write-Host '== uninstall'
& .\deploy\windows\uninstall-agent.ps1
Remove-Item -Force -ErrorAction SilentlyContinue $probe
Expect 'service removed' (-not (Get-Service $name -ErrorAction SilentlyContinue))
Expect 'Event Log Readers membership removed' (-not (Get-LocalGroupMember -SID 'S-1-5-32-573' | Where-Object { $_.SID.Value -eq $sid }))
Expect 'task definitions grant removed' (-not (Test-Grant (Join-Path $env:windir 'System32\Tasks')))
Expect 'IIS configuration grant removed' (-not (Test-Grant $iis))
Expect 'WMI subscription grant removed' (-not (Get-WmiSddl).Contains($sid))
Expect 'self-update task removed' (-not (Get-ScheduledTask -TaskName 'ssh-mcp-agent-update' -TaskPath '\ssh-mcp\' -ErrorAction SilentlyContinue))
Expect 'firewall rule removed' (-not (Get-NetFirewallRule -DisplayName 'ssh-mcp-agent: no inbound' -ErrorAction SilentlyContinue))

if ($failures.Count -gt 0) { throw "$($failures.Count) check(s) failed: $($failures -join '; ')" }
Write-Host 'all checks passed'

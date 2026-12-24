# services: Windows services with start mode, state, binary path and account.
$state = Get-SshMcpParam -Name 'State' -Pattern '^(all|running|stopped|auto-stopped|non-microsoft)$' -Default 'all'
$svcs = @(Get-CimInstance -ClassName Win32_Service | Sort-Object -Property Name)
foreach ($s in $svcs) {
    # (no 'continue' inside switch: in PowerShell it would only leave the switch)
    $keep = $true
    if ($state -eq 'running') { $keep = $s.State -eq 'Running' }
    elseif ($state -eq 'stopped') { $keep = $s.State -eq 'Stopped' }
    elseif ($state -eq 'auto-stopped') { $keep = $s.StartMode -eq 'Auto' -and $s.State -ne 'Running' }
    elseif ($state -eq 'non-microsoft') { $keep = -not ($s.PathName -and $s.PathName.ToLowerInvariant() -match '\\windows\\(system32|syswow64)\\(svchost\.exe|lsass\.exe|services\.exe)') }
    if (-not $keep) { continue }
    Out-Json ([ordered]@{ name = $s.Name; display = $s.DisplayName; state = $s.State; start = $s.StartMode; delayed = $s.DelayedAutoStart; account = $s.StartName; pid = $s.ProcessId; path = $s.PathName; description = if ($s.Description -and $s.Description.Length -gt 120) { $s.Description.Substring(0, 120) } else { $s.Description } })
}
Write-Page

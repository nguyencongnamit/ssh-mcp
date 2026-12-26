# scheduled_tasks: every task with its actions, triggers, principal and registration date.
$incMs = Get-SshMcpParam -Name 'IncludeMicrosoft' -Pattern '^(true|false)$' -Default 'false'
# StrictMode makes a missing property fatal, and not every trigger or action is a CIM object
# with CimClass (seen on Windows 11), so read every property through this guard.
function Get-Prop($o, [string]$n) { if ($null -ne $o -and $o.PSObject.Properties[$n]) { $o.$n } else { $null } }
function Get-CimKind($o) {
    $c = Get-Prop $o 'CimClass'
    if ($c) { return [string]$c.CimClassName }
    if ($null -ne $o) { return ([string]$o.PSObject.TypeNames[0]) -replace '^.*[/#]', '' }
    return 'unknown'
}
foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Sort-Object -Property TaskPath, TaskName)) {
    if ($incMs -eq 'false' -and $t.TaskPath -like '\Microsoft\*') { continue }
    $acts = @($t.Actions | ForEach-Object {
        if (Get-Prop $_ 'Execute') { ([string](Get-Prop $_ 'Execute') + ' ' + [string](Get-Prop $_ 'Arguments')).Trim() } else { Get-CimKind $_ }
    })
    $trig = @($t.Triggers | ForEach-Object {
        $tt = (Get-CimKind $_) -replace '^MSFT_Task', '' -replace 'Trigger$', ''
        $sb = Get-Prop $_ 'StartBoundary'
        if ($sb) { $tt + '@' + $sb } else { $tt }
    })
    $info = $null; try { $info = Get-ScheduledTaskInfo -InputObject $t -ErrorAction Stop } catch { }
    Out-Json ([ordered]@{
        path = $t.TaskPath + $t.TaskName; state = '' + $t.State; created_by = Get-Prop $t 'Author'; registered = Get-Prop $t 'Date'
        user = Get-Prop (Get-Prop $t 'Principal') 'UserId'; run_level = '' + (Get-Prop (Get-Prop $t 'Principal') 'RunLevel'); hidden = Get-Prop (Get-Prop $t 'Settings') 'Hidden'
        actions = $acts; triggers = $trig
        last_run = if ($info) { Get-UtcString $info.LastRunTime } else { $null }; last_result = if ($info) { $info.LastTaskResult } else { $null }
        next_run = if ($info) { Get-UtcString $info.NextRunTime } else { $null }
    })
}
Write-Page

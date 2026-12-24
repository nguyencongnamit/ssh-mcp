# scheduled_tasks: every task with its actions, triggers, principal and registration date.
$incMs = Get-SshMcpParam -Name 'IncludeMicrosoft' -Pattern '^(true|false)$' -Default 'false'
foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Sort-Object -Property TaskPath, TaskName)) {
    if ($incMs -eq 'false' -and $t.TaskPath -like '\Microsoft\*') { continue }
    $acts = @($t.Actions | ForEach-Object {
        if ($_.PSObject.Properties['Execute']) { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() } else { $_.CimClass.CimClassName }
    })
    $trig = @($t.Triggers | ForEach-Object {
        $tt = $_.CimClass.CimClassName -replace '^MSFT_Task', '' -replace 'Trigger$', ''
        if ($_.PSObject.Properties['StartBoundary'] -and $_.StartBoundary) { $tt + '@' + $_.StartBoundary } else { $tt }
    })
    $info = $null; try { $info = Get-ScheduledTaskInfo -InputObject $t -ErrorAction Stop } catch { }
    Out-Json ([ordered]@{
        path = $t.TaskPath + $t.TaskName; state = '' + $t.State; author = $t.Author; registered = $t.Date
        user = $t.Principal.UserId; run_level = '' + $t.Principal.RunLevel; hidden = $t.Settings.Hidden
        actions = $acts; triggers = $trig
        last_run = if ($info) { Get-UtcString $info.LastRunTime } else { $null }; last_result = if ($info) { $info.LastTaskResult } else { $null }
        next_run = if ($info) { Get-UtcString $info.NextRunTime } else { $null }
    })
}
Write-Page

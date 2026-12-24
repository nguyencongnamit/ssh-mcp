# ps: processes with parent, owner, start time, path and command line.
$limit = [int](Get-SshMcpParam -Name 'Limit' -Pattern '^[0-9]{1,3}$' -Default '100')
if ($limit -lt 1 -or $limit -gt 500) { $limit = 100 }
$sortBy = Get-SshMcpParam -Name 'Sort' -Pattern '^(cpu|memory|start|pid)$' -Default 'cpu'
$procs = @(Get-CimInstance -ClassName Win32_Process)
$perf = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $perf[$_.Id] = $_ }
$byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
$rows = foreach ($p in $procs) {
    $gp = $perf[[int]$p.ProcessId]
    $cpu = $null; if ($gp) { try { $cpu = [Math]::Round($gp.TotalProcessorTime.TotalSeconds, 1) } catch { } }
    [pscustomobject]@{ p = $p; cpu = $cpu; mem = $p.WorkingSetSize; start = $p.CreationDate }
}
switch ($sortBy) {
    'cpu' { $rows = $rows | Sort-Object -Property cpu -Descending }
    'memory' { $rows = $rows | Sort-Object -Property mem -Descending }
    'start' { $rows = $rows | Sort-Object -Property start -Descending }
    'pid' { $rows = $rows | Sort-Object -Property { $_.p.ProcessId } }
}
Out-Line ('# ' + $procs.Count + ' processes, showing ' + [Math]::Min($limit, $procs.Count) + ' by ' + $sortBy)
foreach ($r in ($rows | Select-Object -First $limit)) {
    $p = $r.p
    $owner = $null
    try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $owner = $o.Domain + '\' + $o.User } } catch { }
    $parent = $byPid[[int]$p.ParentProcessId]
    Out-Json ([ordered]@{
        pid = $p.ProcessId; ppid = $p.ParentProcessId; parent = if ($parent) { $parent.Name } else { $null }
        name = $p.Name; user = $owner; start = Get-UtcString $p.CreationDate; cpu_s = $r.cpu
        mem_mb = [Math]::Round($p.WorkingSetSize / 1MB, 1); session = $p.SessionId
        path = $p.ExecutablePath; cmd = $p.CommandLine
    })
}
Write-Page

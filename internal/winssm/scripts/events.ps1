# event_log: events from one channel, filtered by IDs and time, as JSON lines with named event data.
$channel = Get-SshMcpParam -Name 'Channel' -Pattern '^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,127}$' -Default 'System'
$ids = Get-SshMcpParam -Name 'Ids' -Pattern '^([0-9]{1,5}(,[0-9]{1,5}){0,19})?$' -Default ''
$since = Get-SshMcpParam -Name 'Since' -Pattern '^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?$' -Default ''
$until = Get-SshMcpParam -Name 'Until' -Pattern '^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?$' -Default ''
$max = [int](Get-SshMcpParam -Name 'MaxEvents' -Pattern '^[0-9]{1,3}$' -Default '100')
if ($max -lt 1 -or $max -gt 500) { $max = 100 }
$order = Get-SshMcpParam -Name 'Order' -Pattern '^(newest|oldest)$' -Default 'newest'
$contains = Get-SshMcpParam -Name 'Contains' -Pattern '^[A-Za-z0-9 ._:@\\/-]{0,128}$' -Default ''

$filter = @{ LogName = $channel }
if ($ids -ne '') { $filter['Id'] = [int[]]($ids -split ',') }
$inv = [System.Globalization.CultureInfo]::InvariantCulture
$styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
if ($since -ne '') { $filter['StartTime'] = [datetime]::ParseExact($since, "yyyy-MM-dd'T'HH:mm:ss'Z'", $inv, $styles).ToLocalTime() }
if ($until -ne '') { $filter['EndTime'] = [datetime]::ParseExact($until, "yyyy-MM-dd'T'HH:mm:ss'Z'", $inv, $styles).ToLocalTime() }

$log = Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue
if ($null -eq $log) { throw ('ssh-mcp: no such event channel: ' + $channel) }
Out-Line ('# channel=' + $log.LogName + ' records=' + $log.RecordCount + ' oldest_kept=' + (Get-UtcString $log.LastWriteTime) + ' max_size_mb=' + [Math]::Round($log.MaximumSizeInBytes / 1MB) + ' mode=' + $log.LogMode + ' order=' + $order)

$fetch = $max; if ($contains -ne '') { $fetch = [Math]::Min(5000, $max * 20) }
$args2 = @{ FilterHashtable = $filter; MaxEvents = $fetch; ErrorAction = 'SilentlyContinue' }
if ($order -eq 'oldest') { $args2['Oldest'] = $true }
$evs = @(Get-WinEvent @args2)
$shown = 0
foreach ($e in $evs) {
    $data = [ordered]@{}
    try {
        $x = [xml]$e.ToXml()
        $nodes = @()
        if ($x.Event.PSObject.Properties['EventData'] -and $x.Event.EventData) { $nodes = @($x.Event.EventData.ChildNodes) }
        elseif ($x.Event.PSObject.Properties['UserData'] -and $x.Event.UserData) { $nodes = @($x.Event.UserData.FirstChild.ChildNodes) }
        $k = 0
        foreach ($d in $nodes) {
            $name = $null
            if ($d.PSObject.Properties['Name'] -and $d.Name -and $d.Name -ne '#text' -and $d.Name -ne 'Data') { $name = $d.Name }
            elseif ($d.Attributes -and $d.Attributes['Name']) { $name = $d.Attributes['Name'].Value }
            if (-not $name) { $name = 'p' + $k }
            $data[$name] = $d.InnerText
            $k++
        }
    } catch { }
    $msg = $null
    try { if ($e.Message) { $msg = ($e.Message -split "`r?`n")[0]; if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) } } } catch { }
    $row = [ordered]@{ time = Get-UtcString $e.TimeCreated; id = $e.Id; record = $e.RecordId; provider = $e.ProviderName; level = $e.LevelDisplayName; user = if ($e.UserId) { $e.UserId.Value } else { $null }; msg = $msg; data = $data }
    $line = $row | ConvertTo-Json -Compress -Depth 5
    if ($contains -ne '' -and $line.IndexOf($contains, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
    Out-Line $line
    $shown++
    if ($shown -ge $max) { break }
}
Out-Line ('# shown=' + $shown + ' scanned=' + $evs.Count)
Write-Page

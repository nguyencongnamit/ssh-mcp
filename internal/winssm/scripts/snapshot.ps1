# incident_snapshot: the read-only tool scripts above, run once each as
# functions (Get-SshMcpSnap*), plus files changed in the last N hours under
# a fixed list of folders. The document's output goes to the evidence bucket
# (send-command --output-s3-bucket-name); the summary and the per-section
# SHA-256 manifest come first, so they fit the inline output the server
# reads back. Only Reason and Hours come from the caller, both checked by
# pattern; every other parameter is fixed here.
$reason = Get-SshMcpParam -Name 'Reason' -Pattern '^([A-Za-z0-9][A-Za-z0-9 _.,:#/()+=@-]{2,199})?$' -Default ''
if ($reason -eq '') { throw 'ssh-mcp: reason is required' }
$hours = [int](Get-SshMcpParam -Name 'Hours' -Pattern '^[0-9]{1,3}$' -Default '24')
if ($hours -lt 1 -or $hours -gt 168) { $hours = 24 }

$script:SshMcpSnapshot = $true
$started = (Get-Date).ToUniversalTime()
$sha = [System.Security.Cryptography.SHA256]::Create()
$utf8 = New-Object System.Text.UTF8Encoding($false)
$sections = New-Object System.Collections.ArrayList

function Get-SshMcpHash {
    param([string]$Text)
    return (-join ($sha.ComputeHash($utf8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }))
}

# Save-SshMcpSection keeps what the last tool wrote (through Write-Page, or
# up to the error) as one redacted, hashed section.
function Save-SshMcpSection {
    param([string]$Name, [string]$Err)
    $text = $script:SnapText + $script:SshMcpOut.ToString()
    if ($Err) { $text = $text + 'error: ' + $Err + "`n" }
    $text = Protect-SshMcpText $text
    [void]$sections.Add([pscustomobject]@{ name = $Name; text = $text; sha256 = (Get-SshMcpHash $text); chars = $text.Length; err = $Err })
    $script:SnapText = ''
    [void]$script:SshMcpOut.Clear()
}

function Use-SshMcpParam {
    param([string]$Name, [string]$Value)
    [Environment]::SetEnvironmentVariable('SSM_' + $Name, $Value, 'Process')
}

$e = $null; try { Get-SshMcpSnapOverview } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'host_overview' $e
Use-SshMcpParam 'Limit' '500'; Use-SshMcpParam 'Sort' 'pid'
$e = $null; try { Get-SshMcpSnapPs } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'ps' $e
Use-SshMcpParam 'Scope' 'all'
$e = $null; try { Get-SshMcpSnapNet } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'listening_ports' $e
$e = $null; try { Get-SshMcpSnapAutoruns } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'autoruns' $e
Use-SshMcpParam 'IncludeMicrosoft' 'true'
$e = $null; try { Get-SshMcpSnapTasks } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'scheduled_tasks' $e
Use-SshMcpParam 'State' 'all'
$e = $null; try { Get-SshMcpSnapServices } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'services' $e
$e = $null; try { Get-SshMcpSnapAccounts } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'local_accounts' $e
Use-SshMcpParam 'MaxDetections' '200'
$e = $null; try { Get-SshMcpSnapDefender } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'defender_status' $e
$e = $null; try { Get-SshMcpSnapIis } catch { $e = $_.Exception.Message }; Save-SshMcpSection 'iis_overview' $e

Use-SshMcpParam 'Since' $started.AddHours(-24).ToString('yyyy-MM-ddTHH:mm:ssZ')
Use-SshMcpParam 'MaxEvents' '500'
Use-SshMcpParam 'Order' 'newest'
foreach ($ch in @('Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational')) {
    Use-SshMcpParam 'Channel' $ch
    $e = $null; try { Get-SshMcpSnapEvents } catch { $e = $_.Exception.Message }; Save-SshMcpSection ('event_log ' + $ch) $e
}

# Files changed in the window under fixed folders. Walked one directory at a
# time so no reparse point (junction, symlink) is ever followed.
$cut = $started.AddHours(-$hours)
$roots = @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users', 'C:\inetpub', 'C:\Windows\System32\Tasks', 'C:\Windows\Tasks', 'C:\PerfLogs', 'C:\Windows\System32\drivers', 'C:\Windows\System32\wbem')
$exeRe = '\.(exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|jse|hta|scr|aspx|ashx|asmx|jsp|php)$'
$found = 0; $hashed = 0; $visited = 0; $exeCount = @{}
foreach ($root in $roots) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@($root, 0))
    while ($queue.Count -gt 0 -and $visited -lt 200000 -and $found -lt 3000) {
        $cur = $queue.Dequeue()
        $items = @(Get-ChildItem -LiteralPath $cur[0] -Force -ErrorAction SilentlyContinue)
        foreach ($it in $items) {
            $visited++
            if ($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            if ($it.PSIsContainer) {
                if ($cur[1] -lt 8) { $queue.Enqueue(@($it.FullName, ($cur[1] + 1))) }
                continue
            }
            $mt = $it.LastWriteTimeUtc; $ct = $it.CreationTimeUtc
            if ($mt -lt $cut -and $ct -lt $cut) { continue }
            $found++
            $h = $null
            if ($hashed -lt 300 -and $it.Length -le 20MB -and -not (Test-SshMcpDenied $it.FullName)) {
                try { $h = (Get-FileHash -LiteralPath $it.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); $hashed++ } catch { }
            }
            if ($it.Name -match $exeRe) { $exeCount[$root] = 1 + [int]$exeCount[$root] }
            Out-Json ([ordered]@{ path = $it.FullName; size = $it.Length; mtime = Get-UtcString $mt; ctime = Get-UtcString $ct; sha256 = $h })
        }
    }
}
Out-Line ('# ' + $found + ' files changed since ' + (Get-UtcString $cut) + ', ' + $hashed + ' hashed, ' + $visited + ' entries visited (caps: 3000 files, 300 hashes, 200000 entries, depth 8)')
Save-SshMcpSection ('changed_files ' + $hours + 'h') $null

# Summary and manifest first, then every section.
$script:SshMcpSnapshot = $false
$sum = New-Object System.Text.StringBuilder
[void]$sum.Append("ssh-mcp incident_snapshot (windows)`n")
[void]$sum.Append('host: ' + $env:COMPUTERNAME + "`n")
[void]$sum.Append('reason: ' + $reason + "`n")
[void]$sum.Append('started: ' + (Get-UtcString $started) + '  finished: ' + (Get-UtcString (Get-Date)) + "`n")
[void]$sum.Append("`n# look first:`n")
foreach ($k in $exeCount.Keys) { [void]$sum.Append('#  - ' + $exeCount[$k] + ' executable or script file(s) changed in the window under ' + $k + "`n") }
foreach ($s in $sections) { if ($s.err) { [void]$sum.Append('#  - section ' + $s.name + ' failed: ' + $s.err + "`n") } }
[void]$sum.Append("`n# manifest: sha256 of each section's text (UTF-8), as written below`n")
foreach ($s in $sections) { [void]$sum.Append($s.sha256 + '  ' + $s.chars + ' chars  ' + $s.name + "`n") }
Write-Output (Protect-SshMcpText $sum.ToString())
foreach ($s in $sections) {
    Write-Output ('===== BEGIN ' + $s.name + ' =====')
    Write-Output $s.text
    Write-Output ('===== END ' + $s.name + ' =====')
}
Write-Page

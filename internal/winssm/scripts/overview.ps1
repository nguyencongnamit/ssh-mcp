# host_overview: OS build and patch level, uptime, disks, memory, CPUs.
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ubr = $null; if ($cv.PSObject.Properties['UBR']) { $ubr = $cv.UBR }
$tz = (Get-CimInstance -ClassName Win32_TimeZone).StandardName
Out-Json ([ordered]@{
    kind = 'os'; computer = $env:COMPUTERNAME; caption = $os.Caption; version = $os.Version
    build = ('' + $os.BuildNumber + '.' + $ubr); display_version = $cv.PSObject.Properties['DisplayVersion'] | ForEach-Object { $_.Value }
    install_date = Get-UtcString $os.InstallDate; last_boot = Get-UtcString $os.LastBootUpTime
    uptime_days = [Math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
    local_time = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz'); time_zone = $tz
    domain = $cs.Domain; part_of_domain = $cs.PartOfDomain
    cpus = $cs.NumberOfLogicalProcessors; memory_gb = [Math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    free_memory_gb = [Math]::Round($os.FreePhysicalMemory * 1KB / 1GB, 1)
})
Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    Out-Json ([ordered]@{ kind = 'disk'; drive = $_.DeviceID; size_gb = [Math]::Round($_.Size / 1GB, 1); free_gb = [Math]::Round($_.FreeSpace / 1GB, 1); fs = $_.FileSystem })
}
$hf = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object -Property InstalledOn -Descending -ErrorAction SilentlyContinue)
Out-Json ([ordered]@{ kind = 'hotfix_summary'; count = $hf.Count; latest = if ($hf.Count) { $hf[0].HotFixID } else { $null }; latest_installed = if ($hf.Count) { Get-UtcString $hf[0].InstalledOn } else { $null } })
$hf | Select-Object -First 10 | ForEach-Object { Out-Json ([ordered]@{ kind = 'hotfix'; id = $_.HotFixID; description = $_.Description; installed = Get-UtcString $_.InstalledOn }) }
$pending = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
Out-Json ([ordered]@{ kind = 'reboot_pending'; value = $pending })
$ssm = Get-Item -LiteralPath (Join-Path $env:ProgramFiles 'Amazon\SSM\amazon-ssm-agent.exe') -ErrorAction SilentlyContinue
if ($ssm) { Out-Json ([ordered]@{ kind = 'ssm_agent'; version = $ssm.VersionInfo.ProductVersion }) }
$iis = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
if ($iis) { Out-Json ([ordered]@{ kind = 'iis'; w3svc = '' + $iis.Status }) }
Write-Page

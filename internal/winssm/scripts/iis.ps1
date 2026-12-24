# iis_overview: sites, bindings, physical paths, log folders and app pool identities, read from
# applicationHost.config. Passwords are never printed; machineKey is reported as present or absent.
$cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
if (-not (Test-Path -LiteralPath $cfgPath)) { Out-Line '# IIS is not installed (no applicationHost.config)'; Write-Page; return }
$xml = New-Object System.Xml.XmlDocument
$xml.XmlResolver = $null
$xml.Load($cfgPath)
$ver = (Get-Item -LiteralPath (Join-Path $env:windir 'System32\inetsrv\w3wp.exe') -ErrorAction SilentlyContinue).VersionInfo.ProductVersion
Out-Json ([ordered]@{ kind = 'iis'; version = $ver; config_modified = Get-UtcString (Get-Item -LiteralPath $cfgPath).LastWriteTimeUtc })
$siteDefaults = $xml.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
$defaultLogDir = if ($siteDefaults) { $siteDefaults.GetAttribute('directory') } else { '%SystemDrive%\inetpub\logs\LogFiles' }
foreach ($site in @($xml.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
    $binds = @($site.SelectNodes('bindings/binding') | ForEach-Object { $_.GetAttribute('protocol') + ' ' + $_.GetAttribute('bindingInformation') })
    $apps = @($site.SelectNodes('application') | ForEach-Object {
        $vd = $_.SelectSingleNode("virtualDirectory[@path='/']")
        $phys = if ($vd) { $vd.GetAttribute('physicalPath') } else { $null }
        $mk = $null
        if ($phys) {
            $wc = Join-Path ([Environment]::ExpandEnvironmentVariables($phys)) 'web.config'
            if (Test-Path -LiteralPath $wc) {
                $raw = [System.IO.File]::ReadAllText($wc)
                $mk = if ($raw -match '(?i)<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)') { 'explicit' } else { 'auto-or-absent' }
            }
        }
        [ordered]@{ path = $_.GetAttribute('path'); pool = $_.GetAttribute('applicationPool'); physical = $phys; machine_key = $mk }
    })
    $lf = $site.SelectSingleNode('logFile')
    $logDir = if ($lf -and $lf.GetAttribute('directory')) { $lf.GetAttribute('directory') } else { $defaultLogDir }
    Out-Json ([ordered]@{ kind = 'site'; name = $site.GetAttribute('name'); id = $site.GetAttribute('id'); state = if ($site.GetAttribute('serverAutoStart') -eq 'false') { 'manual' } else { 'auto' }; bindings = $binds; apps = $apps; log_dir = [Environment]::ExpandEnvironmentVariables($logDir) + '\W3SVC' + $site.GetAttribute('id') })
}
foreach ($pool in @($xml.SelectNodes('/configuration/system.applicationHost/applicationPools/add'))) {
    $pm = $pool.SelectSingleNode('processModel')
    Out-Json ([ordered]@{ kind = 'pool'; name = $pool.GetAttribute('name'); runtime = $pool.GetAttribute('managedRuntimeVersion'); pipeline = $pool.GetAttribute('managedPipelineMode'); identity = if ($pm) { $pm.GetAttribute('identityType') } else { 'ApplicationPoolIdentity' }; user = if ($pm) { $pm.GetAttribute('userName') } else { $null } })
}
$w3 = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction SilentlyContinue)
foreach ($p in $w3) {
    $kids = @(Get-CimInstance -ClassName Win32_Process -Filter ('ParentProcessId=' + $p.ProcessId) -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + '(' + $_.ProcessId + ')' })
    Out-Json ([ordered]@{ kind = 'worker'; pid = $p.ProcessId; start = Get-UtcString $p.CreationDate; cmd = $p.CommandLine; children = $kids })
}
Write-Page

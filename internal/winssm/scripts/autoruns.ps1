# autoruns: persistence locations - Run keys (machine and every loaded user hive), Winlogon,
# IFEO debuggers, AppInit, startup folders, WMI event subscriptions, non-default services.
function Out-Key {
    param([string]$Where, [string]$Key, [string[]]$Only)
    $p = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
    if ($null -eq $p) { return }
    $lw = $null
    foreach ($prop in $p.PSObject.Properties) {
        if ($prop.Name -like 'PS*') { continue }
        if ($Only -and ($Only -notcontains $prop.Name)) { continue }
        Out-Json ([ordered]@{ kind = 'registry'; where = $Where; key = $Key; name = $prop.Name; value = '' + $prop.Value })
    }
}
$runKeys = @('Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
foreach ($k in $runKeys) { Out-Key 'machine' ('HKLM:\' + $k) $null }
foreach ($u in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    if ($u.PSChildName -like '*_Classes') { continue }
    foreach ($k in $runKeys[0..2]) { Out-Key ('user ' + $u.PSChildName) ('Registry::HKEY_USERS\' + $u.PSChildName + '\' + $k) $null }
}
Out-Key 'winlogon' 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' @('Shell', 'Userinit', 'Taskman', 'AppSetup')
Out-Key 'appinit' 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows' @('AppInit_DLLs', 'LoadAppInit_DLLs')
Out-Key 'lsa' 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' @('Security Packages', 'Authentication Packages', 'Notification Packages', 'RunAsPPL')
foreach ($i in @(Get-ChildItem -LiteralPath 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
    Out-Key 'ifeo' $i.PSPath.Replace('Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE', 'HKLM:') @('Debugger', 'GlobalFlag')
}
$startup = @((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'))
foreach ($p in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue)) {
    $startup += (Join-Path $p.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
}
foreach ($d in $startup) {
    foreach ($f in @(Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -eq 'desktop.ini') { continue }
        Out-Json ([ordered]@{ kind = 'startup_folder'; path = $f.FullName; size = $f.Length; modified = Get-UtcString $f.LastWriteTimeUtc; created = Get-UtcString $f.CreationTimeUtc })
    }
}
foreach ($cls in @('__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__FilterToConsumerBinding')) {
    foreach ($w in @(Get-CimInstance -Namespace 'root/subscription' -ClassName $cls -ErrorAction SilentlyContinue)) {
        $o = [ordered]@{ kind = 'wmi'; class = $cls }
        foreach ($n in @('Name', 'Query', 'CommandLineTemplate', 'ExecutablePath', 'ScriptText', 'ScriptFileName', 'Filter', 'Consumer', 'CreatorSID')) {
            if ($w.PSObject.Properties[$n] -and $null -ne $w.$n) { $v = '' + $w.$n; if ($v.Length -gt 500) { $v = $v.Substring(0, 500) + '...' }; $o[$n] = $v }
        }
        Out-Json $o
    }
}
foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) {
    $p = '' + $s.PathName
    if ($p -match '(?i)\\windows\\(system32|syswow64)\\' -and $p -notmatch '(?i)\\(temp|tmp|programdata|users)\\') { continue }
    Out-Json ([ordered]@{ kind = 'service'; name = $s.Name; start = $s.StartMode; state = $s.State; account = $s.StartName; path = $p })
}
Write-Page

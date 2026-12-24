# local_accounts: local users, privileged group members and interactive/RDP logon sessions.
foreach ($u in @(Get-LocalUser -ErrorAction SilentlyContinue)) {
    Out-Json ([ordered]@{ kind = 'user'; name = $u.Name; sid = '' + $u.SID; enabled = $u.Enabled; last_logon = Get-UtcString $u.LastLogon; password_set = Get-UtcString $u.PasswordLastSet; password_expires = Get-UtcString $u.PasswordExpires; description = $u.Description })
}
foreach ($g in @('Administrators', 'Remote Desktop Users', 'Remote Management Users', 'Backup Operators', 'Event Log Readers')) {
    $grp = Get-LocalGroup -Name $g -ErrorAction SilentlyContinue
    if ($null -eq $grp) { continue }
    $members = @()
    try { $members = @(Get-LocalGroupMember -Group $g -ErrorAction Stop | ForEach-Object { '' + $_.Name + ' (' + $_.ObjectClass + ', ' + $_.SID + ')' }) }
    catch {
        # Get-LocalGroupMember fails on orphaned SIDs; fall back to ADSI.
        $adsi = [ADSI]('WinNT://./' + $g + ',group')
        $members = @($adsi.psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) })
    }
    Out-Json ([ordered]@{ kind = 'group'; name = $g; members = $members })
}
foreach ($s in @(Get-CimInstance -ClassName Win32_LogonSession -ErrorAction SilentlyContinue | Where-Object { $_.LogonType -in 2, 10, 11 })) {
    $acct = @(Get-CimAssociatedInstance -InputObject $s -ResultClassName Win32_Account -ErrorAction SilentlyContinue | Select-Object -First 1)
    $type = switch ($s.LogonType) { 2 { 'interactive' } 10 { 'rdp' } 11 { 'cached' } default { '' + $s.LogonType } }
    Out-Json ([ordered]@{ kind = 'session'; type = $type; user = if ($acct.Count) { $acct[0].Caption } else { $null }; start = Get-UtcString $s.StartTime; auth = $s.AuthenticationPackage; logon_id = $s.LogonId })
}
Write-Page

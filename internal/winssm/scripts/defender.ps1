# defender_status: Defender health, settings that attackers change (exclusions, real-time,
# tamper protection), and recent detections.
$max = [int](Get-SshMcpParam -Name 'MaxDetections' -Pattern '^[0-9]{1,3}$' -Default '50')
if ($max -lt 1 -or $max -gt 500) { $max = 50 }
$st = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($null -eq $st) { Out-Line '# Defender cmdlets unavailable on this host' } else {
    $o = [ordered]@{ kind = 'status' }
    foreach ($n in @('AMServiceEnabled', 'AntivirusEnabled', 'RealTimeProtectionEnabled', 'BehaviorMonitorEnabled', 'IoavProtectionEnabled', 'OnAccessProtectionEnabled', 'IsTamperProtected', 'AMProductVersion', 'AMEngineVersion', 'AntivirusSignatureVersion', 'AntivirusSignatureLastUpdated', 'QuickScanEndTime', 'FullScanEndTime', 'ComputerState')) {
        if ($st.PSObject.Properties[$n]) { $v = $st.$n; if ($v -is [datetime]) { $v = Get-UtcString $v }; $o[$n] = $v }
    }
    Out-Json $o
}
$pref = Get-MpPreference -ErrorAction SilentlyContinue
if ($pref) {
    $o = [ordered]@{ kind = 'preferences' }
    foreach ($n in @('ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'ExclusionIpAddress', 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning', 'DisableArchiveScanning', 'MAPSReporting', 'SubmitSamplesConsent', 'PUAProtection', 'EnableControlledFolderAccess', 'EnableNetworkProtection', 'AttackSurfaceReductionRules_Ids', 'AttackSurfaceReductionRules_Actions', 'ThreatIDDefaultAction_Ids', 'ThreatIDDefaultAction_Actions')) {
        if ($pref.PSObject.Properties[$n]) { $o[$n] = $pref.$n }
    }
    Out-Json $o
}
# Policy-set exclusions live in the registry too (and survive Set-MpPreference resets).
foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions')) {
    foreach ($sub in @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $sub.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $p) { continue }
        foreach ($prop in $p.PSObject.Properties) {
            if ($prop.Name -like 'PS*') { continue }
            Out-Json ([ordered]@{ kind = 'exclusion_registry'; key = $sub.Name; type = $sub.PSChildName; value = $prop.Name })
        }
    }
}
$names = @{}
foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names['' + $t.ThreatID] = $t.ThreatName }
foreach ($d in @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object -Property InitialDetectionTime -Descending | Select-Object -First $max)) {
    Out-Json ([ordered]@{ kind = 'detection'; time = Get-UtcString $d.InitialDetectionTime; remediated = Get-UtcString $d.RemediationTime; threat = $names['' + $d.ThreatID]; threat_id = $d.ThreatID; action_success = $d.ActionSuccess; process = $d.ProcessName; user = $d.DomainUser; resources = @($d.Resources | Select-Object -First 5) })
}
Write-Page

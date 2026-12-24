# listening_ports: listening TCP/UDP endpoints and established TCP connections, with the owning process.
$scope = Get-SshMcpParam -Name 'Scope' -Pattern '^(listen|established|all)$' -Default 'all'
$names = @{}
Get-CimInstance -ClassName Win32_Process | ForEach-Object { $names[[int]$_.ProcessId] = @($_.Name, $_.ExecutablePath) }
function Get-Owner { param([int]$ProcId) $n = $names[$ProcId]; if ($n) { return $n } return @($null, $null) }
if ($scope -ne 'established') {
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object -Property LocalPort | ForEach-Object {
        $o = Get-Owner $_.OwningProcess
        Out-Json ([ordered]@{ proto = 'tcp'; state = 'listen'; local = $_.LocalAddress + ':' + $_.LocalPort; pid = $_.OwningProcess; process = $o[0]; path = $o[1] })
    }
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Sort-Object -Property LocalPort | ForEach-Object {
        $o = Get-Owner $_.OwningProcess
        Out-Json ([ordered]@{ proto = 'udp'; state = 'bound'; local = $_.LocalAddress + ':' + $_.LocalPort; pid = $_.OwningProcess; process = $o[0]; path = $o[1] })
    }
}
if ($scope -ne 'listen') {
    Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Sort-Object -Property RemoteAddress | ForEach-Object {
        $o = Get-Owner $_.OwningProcess
        Out-Json ([ordered]@{ proto = 'tcp'; state = 'established'; local = $_.LocalAddress + ':' + $_.LocalPort; remote = $_.RemoteAddress + ':' + $_.RemotePort; pid = $_.OwningProcess; process = $o[0]; path = $o[1]; since = Get-UtcString $_.CreationTime })
    }
}
Write-Page

# Runs every generated ssh-mcp Windows document's script the way the SSM
# Agent would (Windows PowerShell 5.1, parameters as SSM_* environment
# variables), on a disposable CI runner. Checks that each tool works and that
# hostile inputs are refused on the host itself.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File run-scripts.ps1 -Docs <dir from `ssh-mcp windows documents`>
param([Parameter(Mandatory = $true)][string]$Docs)
$ErrorActionPreference = 'Stop'
$tmp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$work = Join-Path $tmp 'sshmcp-scripts'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$script:failures = 0

function Invoke-Doc {
    param([string]$Name, [hashtable]$Params = @{}, [switch]$NoContract)
    $doc = Get-Content -Raw -LiteralPath (Join-Path $Docs ($Name + '.json')) | ConvertFrom-Json
    $ps1 = Join-Path $work ($Name + '.ps1')
    [System.IO.File]::WriteAllLines($ps1, [string[]]$doc.mainSteps[0].inputs.runCommand)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell.exe'
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $ps1 + '"'
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    foreach ($p in $doc.parameters.PSObject.Properties) {
        $v = $p.Value.default
        if ($Params.ContainsKey($p.Name)) { $v = $Params[$p.Name] }
        if ($NoContract -and $p.Name -eq 'Contract') { continue }
        if ($v -ne '') { $psi.EnvironmentVariables['SSM_' + $p.Name] = $v }
    }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $out = $proc.StandardOutput.ReadToEnd(); $err = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [pscustomobject]@{ Code = $proc.ExitCode; Out = $out; Err = $err }
}

function Expect {
    param([string]$Label, [bool]$Cond, $Res)
    if ($Cond) { Write-Host ('ok   ' + $Label) }
    else {
        $script:failures++
        Write-Host ('FAIL ' + $Label)
        if ($Res) { Write-Host ('  exit=' + $Res.Code); Write-Host ('  out: ' + ($Res.Out -split "`n" | Select-Object -First 8) -join "`n       "); Write-Host ('  err: ' + ($Res.Err -split "`n" | Select-Object -First 8) -join "`n       ") }
    }
}

# Fixtures: an IIS-like log, a junction into the SAM folder, a file with an ADS.
$logDir = 'C:\inetpub\logs\LogFiles\W3SVC1'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$lines = 1..3000 | ForEach-Object { '2026-12-09 10:33:' + ($_ % 60).ToString('00') + ' 10.0.0.1 GET /x' + $_ + ' - 80 - 203.0.113.9 - 200 0 0 12' }
[System.IO.File]::WriteAllLines((Join-Path $logDir 'u_ex261209.log'), [string[]]$lines)
[System.IO.File]::WriteAllText('C:\inetpub\web.config', '<configuration><system.web><machineKey validationKey="00112233445566778899AABBCCDDEEFF00112233" decryptionKey="0011223344556677" /></system.web><connectionStrings><add connectionString="Server=db;User Id=sa;Password=NotARealPassword1;" /></connectionStrings></configuration>')
cmd /c mklink /J C:\inetpub\j C:\Windows\System32\config | Out-Null
Set-Content -LiteralPath 'C:\inetpub\ads.txt' -Value 'visible'
Set-Content -LiteralPath 'C:\inetpub\ads.txt' -Stream hidden -Value 'stream'

# --- every tool runs and produces output
foreach ($t in @(
        @{ n = 'ssh-mcp-win-overview'; p = @{}; want = '"kind":"os"' },
        @{ n = 'ssh-mcp-win-ps'; p = @{ Limit = '20' }; want = '"pid":' },
        @{ n = 'ssh-mcp-win-net'; p = @{}; want = '"state":"listen"' },
        @{ n = 'ssh-mcp-win-services'; p = @{ State = 'running' }; want = '"state":"Running"' },
        @{ n = 'ssh-mcp-win-tasks'; p = @{ IncludeMicrosoft = 'true' }; want = '"path":' },
        @{ n = 'ssh-mcp-win-autoruns'; p = @{}; want = '"kind":' },
        @{ n = 'ssh-mcp-win-accounts'; p = @{}; want = '"kind":"group"' },
        @{ n = 'ssh-mcp-win-defender'; p = @{}; want = '' },
        @{ n = 'ssh-mcp-win-iis'; p = @{}; want = $(if (Test-Path (Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config')) { '"kind":"site"' } else { 'IIS is not installed' }) },
        @{ n = 'ssh-mcp-win-events'; p = @{ Channel = 'System'; MaxEvents = '5' }; want = '"provider":' },
        @{ n = 'ssh-mcp-win-events'; p = @{ Channel = 'Security'; Ids = '4624,4672'; MaxEvents = '3' }; want = '"id":' },
        @{ n = 'ssh-mcp-win-dir'; p = @{ Path = 'C:\inetpub'; Sort = 'modified' }; want = 'web.config' },
        @{ n = 'ssh-mcp-win-tail'; p = @{ Path = ($logDir + '\u_ex261209.log'); Lines = '5' }; want = 'GET /x3000 ' },
        @{ n = 'ssh-mcp-win-read'; p = @{ Path = ($logDir + '\u_ex261209.log'); Length = '200' }; want = 'GET /x1 ' }
    )) {
    $r = Invoke-Doc -Name $t.n -Params $t.p
    Expect ($t.n + ' ' + ($t.p.Keys -join ',')) ($r.Code -eq 0 -and $r.Out.Length -gt 0 -and ($t.want -eq '' -or $r.Out.Contains($t.want))) $r
}

# --- output is redacted on the host
$r = Invoke-Doc -Name 'ssh-mcp-win-read' -Params @{ Path = 'C:\inetpub\web.config' }
Expect 'web.config: machineKey and password redacted on host' ($r.Code -eq 0 -and -not $r.Out.Contains('00112233445566778899') -and -not $r.Out.Contains('NotARealPassword1') -and $r.Out.Contains('[REDACTED]')) $r

# --- paging
$r = Invoke-Doc -Name 'ssh-mcp-win-ps' -Params @{ Limit = '500' }
if ($r.Out -match 'call again with cursor=([0-9]+)') {
    $r2 = Invoke-Doc -Name 'ssh-mcp-win-ps' -Params @{ Limit = '500'; Offset = $Matches[1] }
    Expect 'ps second page' ($r2.Code -eq 0 -and $r2.Out.Length -gt 0) $r2
}
Expect 'ps page fits SSM inline limit' ($r.Out.Length -le 24000) $r

# --- refusals on the host (each must exit non-zero with an ssh-mcp: message)
foreach ($c in @(
        @{ l = 'no SSM_Contract (old agent)'; n = 'ssh-mcp-win-overview'; p = @{}; nc = $true },
        @{ l = 'SAM by floor policy'; n = 'ssh-mcp-win-read'; p = @{ Path = 'C:\Windows\System32\config\SAM' } },
        @{ l = 'junction to SAM folder'; n = 'ssh-mcp-win-read'; p = @{ Path = 'C:\inetpub\j\SYSTEM' } },
        @{ l = 'junction listing'; n = 'ssh-mcp-win-dir'; p = @{ Path = 'C:\inetpub\j' } },
        @{ l = 'alternate data stream'; n = 'ssh-mcp-win-read'; p = @{ Path = 'C:\inetpub\ads.txt:hidden' } },
        @{ l = 'traversal'; n = 'ssh-mcp-win-read'; p = @{ Path = 'C:\inetpub\..\Windows\win.ini' } },
        @{ l = 'device path'; n = 'ssh-mcp-win-read'; p = @{ Path = '\\?\C:\Windows\win.ini' } },
        @{ l = 'trailing dot'; n = 'ssh-mcp-win-read'; p = @{ Path = 'C:\Windows\System32\config\SAM.' } },
        @{ l = 'short name'; n = 'ssh-mcp-win-dir'; p = @{ Path = 'C:\PROGRA~1' } },
        @{ l = 'reserved device'; n = 'ssh-mcp-win-read'; p = @{ Path = 'C:\inetpub\CON' } },
        @{ l = 'injected sort'; n = 'ssh-mcp-win-ps'; p = @{ Sort = 'cpu; Remove-Item C:\inetpub\web.config' } },
        @{ l = 'injected channel'; n = 'ssh-mcp-win-events'; p = @{ Channel = "System'; Remove-Item C:\inetpub\web.config; '" } },
        @{ l = 'subexpression in contains'; n = 'ssh-mcp-win-events'; p = @{ Contains = '$(Remove-Item C:\inetpub\web.config)' } },
        @{ l = 'empty path'; n = 'ssh-mcp-win-read'; p = @{ Path = '' } }
    )) {
    $r = Invoke-Doc -Name $c.n -Params $c.p -NoContract:([bool]$c['nc'])
    Expect ('refused: ' + $c.l) ($r.Code -ne 0 -and ($r.Err + $r.Out) -match 'ssh-mcp:') $r
}
Expect 'web.config survived every injection attempt' (Test-Path -LiteralPath 'C:\inetpub\web.config') $null

if ($script:failures) { Write-Host ("$script:failures failure(s)"); exit 1 }
Write-Host 'all Windows script checks passed'

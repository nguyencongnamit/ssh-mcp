# ssh-mcp common preamble. Prepended to every tool script.
#
# Rules for every script in this folder (enforced by lint_test.go):
#  - parameters arrive ONLY as $env:SSM_<Name> (document interpolationType
#    ENV_VAR); a script never contains double-brace substitutions;
#  - no Invoke-Expression, Start-Process, Add-Type, New-Object -ComObject,
#    Set-*/New-*/Remove-*/Stop-*/Restart-* cmdlets, no -Command strings;
#  - file paths are used only with -LiteralPath or System.IO with an
#    already-validated path;
#  - output goes through Out-Line / Out-Json and leaves through Write-Page,
#    which caps, redacts and pages it.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3.0

$script:SshMcpOut = New-Object System.Text.StringBuilder
$script:PageChars = 20000
# Snapshot mode (incident_snapshot only): Write-Page hands the text to the
# snapshot driver instead of printing one page.
$script:SshMcpSnapshot = $false
$script:SnapText = ''

function Get-SshMcpParam {
    param([string]$Name, [string]$Pattern, [string]$Default)
    $v = [Environment]::GetEnvironmentVariable('SSM_' + $Name)
    if ($null -eq $v -or $v -eq '') { $v = $Default }
    if ($v -notmatch $Pattern) { throw ('ssh-mcp: parameter ' + $Name + ' is invalid') }
    return $v
}

# The Contract parameter has a fixed value. If the agent is too old for
# ENV_VAR interpolation it is not set and the call stops here, before any
# other parameter could have been substituted anywhere.
if ([Environment]::GetEnvironmentVariable('SSM_Contract') -ne '1') {
    throw 'ssh-mcp: SSM_Contract not set; SSM Agent 3.3.2746.0 or later is required (ENV_VAR interpolation)'
}
$script:Offset = [int](Get-SshMcpParam -Name 'Offset' -Pattern '^[0-9]{1,9}$' -Default '0')

function Out-Line { param([string]$Text) [void]$script:SshMcpOut.Append($Text).Append("`n") }

function Out-Json {
    param($Object)
    Out-Line ($Object | ConvertTo-Json -Compress -Depth 5)
}

function Get-UtcString {
    param($Date)
    if ($null -eq $Date) { return $null }
    try { return ([datetime]$Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { return $null }
}

# Host-side redaction: a first pass before the text leaves the host (and
# before SSM keeps a copy in command history). The server redacts again.
$script:Redactions = @(
    @('(?i)((?:validationKey|decryptionKey)\s*=\s*["'']?)[^"''\s>]+', '$1[REDACTED]'),
    @('(?i)((?:password|passwd|pwd)\s*[=:]\s*["'']?)[^;"''\s,}]+', '$1[REDACTED]'),
    @('(?i)(ConvertTo-SecureString\s+(?:-String\s+)?["''])[^"'']+', '$1[REDACTED]'),
    @('(?i)(\bnet1?(?:\.exe)?\s+user\s+[^\s/]+\s+)[^\s/*]\S*', '$1[REDACTED]'),
    @('\b(?:AKIA|ASIA)[A-Z0-9]{16}\b', '[REDACTED]'),
    @('(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\z)', '[REDACTED]')
)

function Protect-SshMcpText {
    param([string]$Text)
    foreach ($r in $script:Redactions) { $Text = [regex]::Replace($Text, $r[0], $r[1]) }
    return $Text
}

function Write-Page {
    if ($script:SshMcpSnapshot) {
        $script:SnapText = $script:SnapText + $script:SshMcpOut.ToString()
        [void]$script:SshMcpOut.Clear()
        return
    }
    $all = Protect-SshMcpText $script:SshMcpOut.ToString()
    if ($script:Offset -ge $all.Length) {
        if ($script:Offset -gt 0) { Write-Output ('[ssh-mcp: cursor ' + $script:Offset + ' is past the end (' + $all.Length + ' chars)]') }
        return
    }
    $n = [Math]::Min($script:PageChars, $all.Length - $script:Offset)
    $page = $all.Substring($script:Offset, $n)
    Write-Output $page
    $next = $script:Offset + $n
    if ($next -lt $all.Length) {
        Write-Output ('[ssh-mcp: more output; call again with cursor=' + $next + ' (total ' + $all.Length + ' chars)]')
    }
}

# Windows path rules, repeated on the host (the server checks first).
# Credential stores and memory images are refused even if a server policy
# allowed them.
$script:FloorDeny = @(
    '\\windows\\system32\\config\\(regback\\)?(sam|security)',
    '\\ntds\.dit$', '\\microsoft\\(protect|credentials|vault)(\\|$)',
    '\\user data\\[^\\]+\\(network\\)?(login data|cookies|web data)',
    '\\user data\\local state$', '\\(key4\.db|logins\.json|cookies\.sqlite)$',
    '^[a-z]:\\(pagefile|hiberfil|swapfile)\.sys$', '\\(auto)?unattend[^\\]*\.xml$',
    '~[0-9]', '\\\.env(\.|$)', '\.(pem|key|pfx|p12|kdbx)$', '\\id_(rsa|ecdsa|ed25519|dsa)',
    'secret', 'password', 'token', '\\credentials$'
)

function Test-SshMcpPath {
    param([string]$Path)
    if ($Path.Length -gt 1003) { throw 'ssh-mcp: path too long' }
    if ($Path -notmatch '^[A-Za-z]:\\') { throw 'ssh-mcp: path must start with a drive' }
    $rest = $Path.Substring(3)
    if ($rest.Contains(':') -or $Path.StartsWith('\\')) { throw 'ssh-mcp: streams and device paths are not allowed' }
    if ($Path -match '[<>"|?*%`\x00-\x1f]') { throw 'ssh-mcp: character not allowed' }
    foreach ($seg in ($rest.TrimEnd('\') -split '\\')) {
        if ($rest -eq '') { break }
        if ($seg -eq '' -or $seg -eq '.' -or $seg -eq '..' -or $seg.EndsWith('.') -or $seg.EndsWith(' ')) { throw 'ssh-mcp: bad path segment' }
        if ($seg -match '^(con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$|clock\$)(\.|$)') { throw 'ssh-mcp: reserved device name' }
    }
    $lower = $Path.ToLowerInvariant()
    foreach ($d in $script:FloorDeny) { if ($lower -match $d) { throw 'ssh-mcp: path denied by the host floor policy' } }
    # GetFullPath must not change the path (no relative or device tricks left).
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full.TrimEnd('\') -ne $Path.TrimEnd('\')) { throw 'ssh-mcp: path is not canonical' }
    # Refuse any reparse point (symlink, junction, mount point) on the way,
    # since it could lead outside the allowed tree.
    $cur = $Path.Substring(0, 3)
    foreach ($seg in ($rest.TrimEnd('\') -split '\\')) {
        if ($rest -eq '') { break }
        $cur = [System.IO.Path]::Combine($cur, $seg)
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) { throw 'ssh-mcp: not found' }
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw ('ssh-mcp: reparse point on the path: ' + $cur) }
    }
    return $Path
}

function Test-SshMcpDenied {
    param([string]$Path)
    $lower = $Path.ToLowerInvariant()
    foreach ($d in $script:FloorDeny) { if ($lower -match $d) { return $true } }
    return $false
}

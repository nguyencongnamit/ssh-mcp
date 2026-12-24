# read_file: bytes of one file under the allowed paths, opened shared-read so the owner (IIS, etc.) is never blocked.
$path = Test-SshMcpPath (Get-SshMcpParam -Name 'Path' -Pattern '^([A-Za-z]:\\[^"<>|?*%`]{0,1000})?$' -Default '')
$fileOffset = [long](Get-SshMcpParam -Name 'FileOffset' -Pattern '^[0-9]{1,15}$' -Default '0')
$length = [int](Get-SshMcpParam -Name 'Length' -Pattern '^[0-9]{1,6}$' -Default '16384')
if ($length -lt 1 -or $length -gt 16384) { $length = 16384 }
$item = Get-Item -LiteralPath $path -Force
if ($item.PSIsContainer) { throw 'ssh-mcp: is a directory (use list_dir)' }
$fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
try {
    [void]$fs.Seek($fileOffset, [System.IO.SeekOrigin]::Begin)
    $buf = New-Object byte[] $length
    $n = $fs.Read($buf, 0, $length)
    $enc = [System.Text.Encoding]::UTF8
    if ($n -ge 2 -and $buf[0] -eq 0xFF -and $buf[1] -eq 0xFE) { $enc = [System.Text.Encoding]::Unicode }
    Out-Line ('# ' + $path + ' size=' + $fs.Length + ' offset=' + $fileOffset + ' read=' + $n + ' modified=' + (Get-UtcString $item.LastWriteTimeUtc))
    Out-Line ($enc.GetString($buf, 0, $n))
    if ($fileOffset + $n -lt $fs.Length) { Out-Line ('[ssh-mcp: file continues; call again with offset=' + ($fileOffset + $n) + ']') }
} finally { $fs.Dispose() }
Write-Page

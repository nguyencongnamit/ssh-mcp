# tail_file: last N lines of one file under the allowed paths.
$path = Test-SshMcpPath (Get-SshMcpParam -Name 'Path' -Pattern '^([A-Za-z]:\\[^"<>|?*%`]{0,1000})?$' -Default '')
$lines = [int](Get-SshMcpParam -Name 'Lines' -Pattern '^[0-9]{1,4}$' -Default '200')
if ($lines -lt 1 -or $lines -gt 2000) { $lines = 200 }
$item = Get-Item -LiteralPath $path -Force
if ($item.PSIsContainer) { throw 'ssh-mcp: is a directory (use list_dir)' }
$fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
try {
    $want = [long]262144
    $start = [Math]::Max([long]0, $fs.Length - $want)
    [void]$fs.Seek($start, [System.IO.SeekOrigin]::Begin)
    $buf = New-Object byte[] ([int]($fs.Length - $start))
    $n = $fs.Read($buf, 0, $buf.Length)
    $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
    $all = $text -split "`r?`n"
    if ($start -gt 0 -and $all.Count -gt 1) { $all = $all[1..($all.Count - 1)] }
    if ($all.Count -gt 0 -and $all[-1] -eq '') { $all = $all[0..($all.Count - 2)] }
    $take = [Math]::Min($lines, $all.Count)
    # Keep the newest lines inside one page.
    $sel = @($all | Select-Object -Last $take)
    $sb = New-Object System.Text.StringBuilder
    for ($i = $sel.Count - 1; $i -ge 0; $i--) {
        if ($sb.Length + $sel[$i].Length + 1 -gt ($script:PageChars - 200)) { [void]$sb.Insert(0, "[ssh-mcp: older lines cut to fit one page]`n"); break }
        [void]$sb.Insert(0, $sel[$i] + "`n")
    }
    Out-Line ('# ' + $path + ' size=' + $fs.Length + ' modified=' + (Get-UtcString $item.LastWriteTimeUtc))
    [void]$script:SshMcpOut.Append($sb.ToString())
} finally { $fs.Dispose() }
Write-Page

# list_dir: one directory under the allowed paths. Denied names are listed and marked, never opened.
$path = Test-SshMcpPath (Get-SshMcpParam -Name 'Path' -Pattern '^([A-Za-z]:\\[^"<>|?*%`]{0,1000})?$' -Default '')
$sortBy = Get-SshMcpParam -Name 'Sort' -Pattern '^(name|modified|created)$' -Default 'name'
$item = Get-Item -LiteralPath $path -Force
if (-not $item.PSIsContainer) { throw 'ssh-mcp: not a directory' }
$ents = @(Get-ChildItem -LiteralPath $path -Force -ErrorAction SilentlyContinue)
switch ($sortBy) {
    'name' { $ents = $ents | Sort-Object -Property Name }
    'modified' { $ents = $ents | Sort-Object -Property LastWriteTimeUtc -Descending }
    'created' { $ents = $ents | Sort-Object -Property CreationTimeUtc -Descending }
}
Out-Line ('# ' + $path + ' entries=' + $ents.Count + ' sort=' + $sortBy)
Out-Line 'type size modified(UTC) created(UTC) attributes name'
$i = 0
foreach ($e in $ents) {
    $i++; if ($i -gt 1000) { Out-Line '[ssh-mcp: truncated at 1000 entries]'; break }
    $t = if ($e.PSIsContainer) { 'd' } else { '-' }
    if ($e.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { $t = 'l' }
    $size = if ($e.PSIsContainer) { 0 } else { $e.Length }
    $mark = ''; if (Test-SshMcpDenied (Join-Path $path $e.Name)) { $mark = '  [denied]' }
    Out-Line ($t + ' ' + $size + ' ' + (Get-UtcString $e.LastWriteTimeUtc) + ' ' + (Get-UtcString $e.CreationTimeUtc) + ' ' + ('' + $e.Attributes).Replace(' ', '') + ' ' + $e.Name + $mark)
}
Write-Page

# PowerShell 7, no Python used by this test. Never write into a user database.
param([Parameter(Mandatory)][string]$Products)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ("WikiNess été 東京 " + [guid]::NewGuid())
$bundle = Get-Item -Path (Join-Path $Products 'wikiness-dev-*.zip')
$exe = Join-Path $root 'wikiness.exe'
$expected = (Get-Content (Join-Path $Products 'sbom.cdx.json') -Raw | ConvertFrom-Json).components |
    Where-Object { $_.type -eq 'file' -and $_.name -eq 'wikiness.exe' }

function Test-Stats([string]$Directory) {
    [IO.Directory]::CreateDirectory($Directory) | Out-Null
    $db = Join-Path $Directory 'témoin 東京.db'
    Copy-Item (Join-Path $root 'demo.db') $db
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo.FileName = $exe
    $proc.StartInfo.WorkingDirectory = $root
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.Environment['COLUMNS'] = '600'
    $proc.StartInfo.Environment['PATH'] = "$env:SystemRoot\System32"
    $proc.StartInfo.Environment.Remove('PYTHONPATH') | Out-Null
    $proc.StartInfo.Environment.Remove('PYTHONHOME') | Out-Null
    $proc.StartInfo.RedirectStandardOutput = $true
    $proc.StartInfo.RedirectStandardError = $true
    $proc.StartInfo.StandardOutputEncoding = [Text.UTF8Encoding]::new($false, $true)
    foreach ($arg in @('--db', $db, 'stats')) { $proc.StartInfo.ArgumentList.Add($arg) }
    $peak = 0
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        $proc.Start() | Out-Null
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        while (-not $proc.WaitForExit(20)) {
            if ($timer.Elapsed.TotalSeconds -gt 60) { $proc.Kill($true); throw 'Timeout' }
            $proc.Refresh()
            if (-not $proc.HasExited) { $peak = [Math]::Max([long]$peak, $proc.PeakWorkingSet64) }
        }
        $timer.Stop()
        $result = $stdout.GetAwaiter().GetResult()
        if ($proc.ExitCode -ne 0) { throw $stderr.GetAwaiter().GetResult() }
        if ($result -notmatch 'Total CVEs:\s+1\b' -or $result -notmatch '東京') {
            throw "Unexpected UTF-8 output $result"
        }
        "PowerShell $($PSVersionTable.PSVersion), stats $($timer.ElapsedMilliseconds) ms, sampled peak working set $peak bytes, path $($db.Length) chars"
    } finally {
        $proc.Dispose()
    }
}

try {
    [IO.Compression.ZipFile]::ExtractToDirectory($bundle.FullName, $root)
    if ((Get-FileHash $exe -Algorithm SHA256).Hash -ne $expected.hashes[0].content) {
        throw 'Executable digest mismatch'
    }
    Test-Stats $root
    $long = $root
    while ($long.Length -lt 265) { $long = Join-Path $long ('segment ' + 'x' * 26) }
    Test-Stats $long
} finally {
    if (Test-Path -LiteralPath $root) { [IO.Directory]::Delete($root, $true) }
}

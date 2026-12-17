#requires -Version 7.4
# WN-035.01 — Uniquement sur la démonstration synthétique livrée.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$ReportDirectory,
    [ValidateSet('Inspect', 'Smoke', 'VM')][string]$Mode = 'Inspect',
    [string]$ExpectedSha256 = '297cf68f33ddc0f51ea96968bc8d46da2f1ad3eb88f8321bd0ad65fdb1165597',
    [switch]$AttestCleanVM,
    [string]$SnapshotId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$demoDigest = '3665cd3080fab198fd3c39def87cb36ce915f299f6526dbed3a9cfbf148ee5fd'
$results = (New-Item -ItemType Directory -Path $ReportDirectory).FullName
$journal = Join-Path $results 'journal.log'
$work = Join-Path $results 'Essai été 東京'
$portable = Join-Path $work 'Portable'
$demo = Join-Path $portable 'demo.db'
$exe = Join-Path $portable 'wikiness.exe'
$report = [ordered]@{
    mode = $Mode
    vmEvidence = $false
    startedUtc = [DateTime]::UtcNow.ToString('o')
    scriptSha256 = (Get-FileHash -LiteralPath $PSCommandPath).Hash
    expectedSha256 = $ExpectedSha256
    declared = @{ cleanVM = $AttestCleanVM.IsPresent; snapshotId = $SnapshotId }
    measured = [ordered]@{
        powershell = $PSVersionTable.PSVersion.ToString()
        os = [Runtime.InteropServices.RuntimeInformation]::OSDescription
        architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        process = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
    }
    products = @{}
    filesVerified = 0
    commands = @()
    stage = 'start'
    exitCode = 1
    cleaned = $false
}
function Write-Log([string]$Message) {
    Add-Content -LiteralPath $journal -Value "$([DateTime]::UtcNow.ToString('o')) $Message" -Encoding utf8
}
function Set-Step([string]$Name) {
    $report.stage = $Name
    Write-Log $Name
}
function Confirm-Check([bool]$Valid, [string]$Message) {
    if (!$Valid) { throw $Message }
}
function Get-Digest([string]$File) {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLowerInvariant()
}

function Expand-VerifiedZip($File, $Destination, $Hashes) {
    # Liste fermée, sans doublons Windows, ni chemins absolus, ni flux NTFS.
    $zip = [IO.Compression.ZipFile]::OpenRead($File)
    try {
        $seen = @{}
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName
            Confirm-Check ($name -cmatch '^[-A-Za-z0-9_][A-Za-z0-9_ .-]*(/[-A-Za-z0-9_][A-Za-z0-9_ .-]*)*$' -and
                $name -notmatch '[. ](/|$)' -and !$seen.ContainsKey($name) -and $Hashes.ContainsKey($name)) 'Entrée ZIP inattendue'
            $seen[$name] = $true
        }
        Confirm-Check ($seen.Count -eq $Hashes.Count) 'Inventaire ZIP incomplet'
        [IO.Compression.ZipFileExtensions]::ExtractToDirectory($zip, $Destination)
        foreach ($name in $Hashes.Keys) {
            $filePath = Join-Path $Destination $name
            if ($Hashes[$name]) {
                Confirm-Check ((Get-Digest $filePath) -eq $Hashes[$name]) "SHA-256 incorrect pour $name"
            }
        }
    } finally { $zip.Dispose() }
}

function Test-Package {
    Set-Step 'archive'
    $sourceZip = (Resolve-Path -LiteralPath $Archive).ProviderPath
    $report.archiveSha256 = Get-Digest $sourceZip
    Confirm-Check ($report.archiveSha256 -eq $ExpectedSha256) 'Empreinte du paquet incorrecte'

    Set-Step 'manifest'
    $outer = [IO.Compression.ZipFile]::OpenRead($sourceZip)
    try {
        $sum = $outer.GetEntry('SHA256SUMS')
        Confirm-Check ($null -ne $sum -and $sum.Length -lt 4096) 'Manifeste absent ou trop long'
        $reader = [IO.StreamReader]::new($sum.Open())
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                Confirm-Check ($line -cmatch '^([a-f0-9]{64})  ([-a-zA-Z0-9_.]+)$') 'Ligne SHA256SUMS invalide'
                $fileName = $Matches[2]
                $report.products.Add($fileName, $Matches[1])
            }
        } finally { $reader.Dispose() }
    } finally { $outer.Dispose() }
    $names = $report.products.Keys
    Confirm-Check ($names.Count -eq 4 -and $names -ccontains 'sbom.cdx.json') 'Quatre produits requis'
    foreach ($pattern in '^wikiness-.*\.whl$', '^wikiness-.*\.tar\.gz$', '^wikiness-dev-[0-9a-f]{40}\.zip$') {
        Confirm-Check (@($names -cmatch $pattern).Count -eq 1) "Produit attendu $pattern"
    }
    $bundle = @($names -cmatch '\.zip$')[0]
    $report.commit = $bundle -replace '^wikiness-dev-|\.zip$', ''
    $outerHashes = $report.products.Clone()
    $outerHashes['SHA256SUMS'] = $null
    $products = Join-Path $work 'Produits'
    Expand-VerifiedZip $sourceZip $products $outerHashes

    Set-Step 'inventory'
    $sbom = Get-Content -LiteralPath "$products/sbom.cdx.json" -Raw | ConvertFrom-Json
    Confirm-Check ($null -ne $sbom) 'SBOM vide'
    Confirm-Check ($sbom.bomFormat -ceq 'CycloneDX' -and $sbom.specVersion -eq '1.6' -and
        $sbom.metadata.component.name -ceq 'wikiness' -and
        $sbom.metadata.component.version -ceq "dev-$($report.commit)") 'SBOM incohérent'
    $hashes = @{}
    foreach ($component in $sbom.components) {
        if ($component.type -ne 'file') { continue }
        $digest = @($component.hashes | Where-Object alg -eq 'SHA-256')
        Confirm-Check ($digest.Count -eq 1 -and $digest[0].content -match '^[a-f0-9]{64}$') 'Empreinte SBOM invalide'
        $hashes.Add($component.name, $digest[0].content)
    }
    foreach ($required in 'CPython', 'SQLite', 'OpenSSL', 'pyinstaller', 'httpx', 'rich', 'typer') {
        Confirm-Check ($sbom.components.name -contains $required) "Composant manquant $required"
    }
    foreach ($required in 'LICENSE', 'NOTICE', 'DEVELOPMENT.md', 'licenses/CPython.txt', 'wikiness.exe', '_internal/sqlite3.dll') {
        Confirm-Check ($hashes.ContainsKey($required)) "Fichier manquant $required"
    }
    Confirm-Check ($hashes['demo.db'] -eq $demoDigest) 'Démonstration inconnue'
    Expand-VerifiedZip (Join-Path $products $bundle) $portable $hashes
    $report.filesVerified = $hashes.Count
    $report.exeSha256 = $hashes['wikiness.exe']
    $report.demoSha256 = $hashes['demo.db']
    $report.licenseFiles = @($hashes.Keys -like 'licenses/*').Count
    Confirm-Check ($report.licenseFiles -gt 1) 'Licences tierces absentes'
    foreach ($notice in 'LICENSE', 'NOTICE', 'DEVELOPMENT.md', 'licenses/CPython.txt') {
        Confirm-Check ((Get-Item -LiteralPath "$portable/$notice").Length -gt 0) "Notice vide $notice"
    }
    $pe = [IO.BinaryReader]::new([IO.File]::OpenRead($exe))
    try {
        $pe.BaseStream.Position = 0x3c
        $pe.BaseStream.Position = $pe.ReadUInt32()
        Confirm-Check ($pe.ReadUInt32() -eq 0x4550 -and $pe.ReadUInt16() -eq 0x8664) 'PE x64 attendu'
    } finally { $pe.Dispose() }
    Write-Log "$($report.filesVerified) fichiers vérifiés pour $($report.commit)"
}

function Test-Environment {
    Set-Step 'attestation'
    if ($Mode -eq 'VM') {
        Confirm-Check ($AttestCleanVM -and ![string]::IsNullOrWhiteSpace($SnapshotId)) 'Attestation et identifiant de snapshot requis'
    } else {
        Confirm-Check (!$AttestCleanVM -and !$SnapshotId) 'Attestation réservée au mode VM'
    }
    if ($Mode -eq 'Inspect') { return }
    Set-Step 'platform'
    $m = $report.measured
    Confirm-Check ($IsWindows -and $m.architecture -eq 'X64' -and $m.process -eq 'X64') 'Windows et PowerShell x64 requis'
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($results))
    $m.volume = $drive.DriveFormat
    Confirm-Check ($m.volume -eq 'NTFS' -and $drive.DriveType -eq 'Fixed') 'Répertoire de travail local NTFS requis'
    if ($Mode -ne 'VM') { return }

    Set-Step 'environment'
    $m.edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    # whoami inclut également les groupes marqués « refus uniquement » par UAC.
    $groups = & "$env:SystemRoot\System32\whoami.exe" /groups /fo csv /nh
    Confirm-Check ($LASTEXITCODE -eq 0 -and [bool]($groups -match 'S-1-')) 'Groupes du compte indisponibles'
    $m.adminGroup = [bool]($groups -match '"S-1-5-32-544"')
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $m.elevated = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
    $m.ci = [bool]($env:CI -or $env:GITHUB_ACTIONS -or $env:TF_BUILD)
    $m.activeInterfaces = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' }).Count
    $m.pythonCommands = @(Get-Command python.exe, python3.exe, py.exe, pythonw.exe -CommandType Application -All -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty Name -Unique)
    $m.pythonRegistry = @(foreach ($key in 'HKLM:\SOFTWARE\Python','HKLM:\SOFTWARE\WOW6432Node\Python','HKCU:\SOFTWARE\Python') {
        if (Test-Path -LiteralPath $key) { $key }
    })
    $m.wslFeature = @(Get-CimInstance Win32_OptionalFeature -Filter "Name='Microsoft-Windows-Subsystem-Linux'" |
        Select-Object -ExpandProperty InstallState)
    $m.wslPackage = @(Get-AppxPackage -Name '*WindowsSubsystemForLinux*' | Select-Object -ExpandProperty Name)
    $m.wslDistro = Test-Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    Confirm-Check (!$m.ci -and !$m.adminGroup -and !$m.elevated) 'Compte standard hors CI requis'
    Confirm-Check (!$m.activeInterfaces) 'Interface réseau active'
    Confirm-Check (!$m.pythonCommands.Count -and !$m.pythonRegistry.Count) 'Présence Python ou alias ambigu'
    Confirm-Check (!$m.wslPackage.Count -and !$m.wslDistro -and
        $m.wslFeature.Count -eq 1 -and $m.wslFeature[0] -in 2,3) 'WSL présent ou état indéterminé'
}

function Invoke-DemoCli($Name, $Db, $Arguments, [int]$ExpectedCode = 0, [switch]$PlainText) {
    Set-Step $Name
    $proc = [Diagnostics.Process]::new()
    $start = $proc.StartInfo
    $start.FileName = $exe
    $start.WorkingDirectory = $portable
    $start.UseShellExecute = $false
    $start.Environment['PATH'] = "$env:SystemRoot\System32"
    foreach ($key in 'PYTHONPATH', 'PYTHONHOME', 'NVD_API_KEY') { $null = $start.Environment.Remove($key) }
    $start.Environment['COLUMNS'] = '600'
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = $start.StandardErrorEncoding = [Text.UTF8Encoding]::new($false, $true)
    $start.ArgumentList.Add('--db')
    $start.ArgumentList.Add($Db)
    if (!$PlainText) { $start.ArgumentList.Add('--json') }
    foreach ($item in $Arguments) { $start.ArgumentList.Add($item) }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $record = [ordered]@{ test = $Name; expectedCode = $ExpectedCode; exitCode = $null }
    $report.commands += $record
    try {
        $null = $proc.Start()
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit(60000)) {
            $proc.Kill($true)
            $proc.WaitForExit()
            throw 'Délai de 60 s dépassé'
        }
        $record.exitCode = $proc.ExitCode
        $text = $stdout.GetAwaiter().GetResult()
        $err = $stderr.GetAwaiter().GetResult()
        $record.stderrPresent = ![string]::IsNullOrWhiteSpace($err)
        Confirm-Check ($proc.ExitCode -eq $ExpectedCode) "Code obtenu $($proc.ExitCode), attendu $ExpectedCode"
        if ($ExpectedCode) {
            Confirm-Check ($record.stderrPresent -and [string]::IsNullOrWhiteSpace($text)) 'Diagnostic stderr attendu'
            return
        }
        Confirm-Check (!$record.stderrPresent) 'Diagnostic inattendu sur stderr'
        if ($PlainText) { return $text }
        return ($text | ConvertFrom-Json)
    } finally {
        $record.elapsedMs = $timer.ElapsedMilliseconds
        $proc.Dispose()
        Write-Log "$Name code $($record.exitCode) attendu $ExpectedCode durée $($record.elapsedMs) ms"
    }
}

function Test-Demo {
    Set-Step 'fixture'
    $db = Join-Path $work 'Témoin été 東京.db'
    $absent = Join-Path $work 'Absent.db'
    $target = Join-Path $work 'Copie V2.db'
    $restored = Join-Path $work 'Copie restaurée.db'
    [IO.File]::Copy($demo, $db)
    Confirm-Check ((Get-Digest $db) -eq $demoDigest) 'Copie non conforme'

    $text = Invoke-DemoCli 'stats-text' $db @('stats') -PlainText
    Confirm-Check ($text -match 'Total CVEs:\s+1\b' -and $text.Contains('Témoin été 東京.db')) 'Texte UTF-8 inattendu'
    $report.stats = Invoke-DemoCli 'stats-json' $db @('stats')
    Confirm-Check ($report.stats.total_cves -eq 1) 'Une seule ligne synthétique attendue'
    Invoke-DemoCli 'missing-db' $absent @('stats') 1
    Confirm-Check (!(Test-Path -LiteralPath $absent)) 'Base absente créée'
    Invoke-DemoCli 'invalid-option' $db @('stats', '--option-inconnue') 2

    $initial = Invoke-DemoCli 'fts5-original' $db @('db', 'check')
    Confirm-Check ($initial.integrity -eq 'ok' -and $initial.state -eq 'late') 'Intégrité de la copie 0.1'
    $plan = Invoke-DemoCli 'dry-run' $db @('db', 'migrate', '--dry-run', '--output', $target)
    Confirm-Check ($plan.state -eq 'planned' -and !(Test-Path -LiteralPath $target) -and
        !(Test-Path -LiteralPath "$target.operation")) 'Simulation non conforme'

    $run = Invoke-DemoCli 'migrate' $db @('db', 'migrate', '--output', $target)
    Confirm-Check ($run.state -eq 'completed' -and $run.version -eq 2) 'Migration incomplète'
    $report.v2Sha256 = Get-Digest $target
    Confirm-Check ($report.v2Sha256 -eq $run.sha256) 'Empreinte V2 incorrecte'
    $backup = [IO.Path]::GetFullPath($run.backup)
    Confirm-Check ([IO.Path]::GetDirectoryName($backup) -eq "$target.operation" -and
        $backup.EndsWith('.sqlite') -and !(Get-Item -LiteralPath $backup).LinkType) 'Chemin de sauvegarde inattendu'
    $report.backupSha256 = Get-Digest $backup
    Confirm-Check ($report.backupSha256 -eq $run.backup_sha256) 'Empreinte de sauvegarde incorrecte'
    $check = Invoke-DemoCli 'fts5-v2' $target @('db', 'check')
    Confirm-Check ($check.state -eq 'v2' -and $check.integrity -eq 'ok') 'Intégrité V2'
    $v2Stats = Invoke-DemoCli 'stats-v2' $target @('stats')
    $expected = $report.stats | ConvertTo-Json -Compress
    Confirm-Check (($v2Stats | ConvertTo-Json -Compress) -ceq $expected) 'Statistiques V2 différentes'

    $restore = Invoke-DemoCli 'restore' $db @('db', 'restore', '--from', $backup,
        '--sha256', $report.backupSha256, '--output', $restored)
    $report.restoredSha256 = Get-Digest $restored
    Confirm-Check ($restore.state -eq 'completed' -and $restore.sha256 -eq $report.restoredSha256) 'Restauration incomplète'
    $check = Invoke-DemoCli 'fts5-restored' $restored @('db', 'check')
    $report.restoredState = $check.state
    Confirm-Check ($check.state -eq 'late' -and $check.integrity -eq 'ok') 'Intégrité après restauration'
    $afterStats = Invoke-DemoCli 'stats-restored' $restored @('stats')
    Confirm-Check (($afterStats | ConvertTo-Json -Compress) -ceq $expected) 'Statistiques restaurées différentes'
    $report.backupUnchanged = (Get-Digest $backup) -eq $report.backupSha256
    $report.copyUnchanged = (Get-Digest $db) -eq $demoDigest
    Confirm-Check ($report.backupUnchanged -and $report.copyUnchanged) 'Copie source ou sauvegarde modifiée'
}

try {
    Test-Environment
    Test-Package
    if ($Mode -ne 'Inspect') { Test-Demo }
    Set-Step 'preservation'
    $report.originalUnchanged = ((Get-Digest $demo) -eq $demoDigest -and
        (Get-Digest (Resolve-Path -LiteralPath $Archive).ProviderPath) -eq $report.archiveSha256)
    Confirm-Check $report.originalUnchanged 'ZIP ou démonstration modifiés'
    Set-Step 'complete'
    $report.exitCode = 0
} catch {
    $report.error = $_.Exception.Message
    Write-Log "Échec ligne $($_.InvocationInfo.ScriptLineNumber) $($report.error)"
} finally {
    try {
        if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work, $true) }
        $report.cleaned = $true
    } catch {
        $report.exitCode = 1
        $report.stage = 'cleanup'
        $report.cleanupError = $_.Exception.Message
        Write-Log 'Nettoyage incomplet'
    }
    $report.vmEvidence = ($Mode -eq 'VM' -and $report.exitCode -eq 0)
    $report.finishedUtc = [DateTime]::UtcNow.ToString('o')
    Write-Log "$Mode code $($report.exitCode)"
    $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath "$results/report.json" -Encoding utf8
    Write-Host "$Mode code $($report.exitCode) — $results/report.json"
}
exit $report.exitCode

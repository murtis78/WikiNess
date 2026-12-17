#requires -Version 7.4
# Tests de contrat hors ligne. N'exécute jamais le binaire Windows.
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Results
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$scriptPath = Join-Path $PSScriptRoot 'Invoke-Qualification.ps1'
$original = (Resolve-Path -LiteralPath $Archive).ProviderPath
$initial = (Get-FileHash -LiteralPath $original).Hash
$root = (New-Item -ItemType Directory -Path $Results).FullName
function Test-Case($Name, $InputZip, $ExitCode, $ExpectedStage, $Options = @()) {
    $out = Join-Path $root $Name
    & (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $scriptPath -Archive $InputZip -ReportDirectory $out @Options | Out-Host
    if ($LASTEXITCODE -ne $ExitCode -or !(Test-Path -LiteralPath "$out/report.json")) {
        throw "$Name : code $LASTEXITCODE (attendu $ExitCode) ou rapport absent"
    }
    $result = Get-Content -Raw -LiteralPath "$out/report.json" | ConvertFrom-Json
    if ($result.stage -ne $ExpectedStage -or $result.exitCode -ne $ExitCode -or
        $result.commands.Count -or !$result.cleaned -or !(Test-Path -LiteralPath "$out/journal.log")) {
        throw "$Name : étape, code, traces ou nettoyage incorrects"
    }
    Write-Host "OK $Name"
    return $result
}

$ok = Test-Case 'intact été 東京' $original 0 'complete'
# Une seconde tentative doit préserver le dossier de preuves existant.
$out = Join-Path $root 'intact été 東京'
$previous = (Get-FileHash -LiteralPath "$out/report.json").Hash
& (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $scriptPath -Archive $original -ReportDirectory $out 2>$null
if (!$LASTEXITCODE -or (Get-FileHash -LiteralPath "$out/report.json").Hash -ne $previous) {
    throw 'Écrasement de preuves existantes'
}
Write-Host 'OK préservation des preuves'
if ($ok.mode -ne 'Inspect' -or $ok.filesVerified -ne 124 -or $ok.vmEvidence -or
    $ok.exeSha256 -ne 'fb4244a9c628ff6800aa9fcff154001e83d0a13ac7c461a0ba515bf3ff93d819') {
    throw 'Inventaire du portable ou portée de la preuve incorrects'
}

$null = Test-Case 'empreinte-invalide' $original 1 'archive' @('-ExpectedSha256', ('0' * 64))
$null = Test-Case 'sans-attestation' $original 1 'attestation' @('-Mode', 'VM')
if (!$IsWindows) {
    $null = Test-Case 'hors-windows' $original 1 'platform' @('-Mode', 'Smoke')
}

# Un nouveau SHA du transport ne dispense ni du manifeste ni du SBOM.
$copy = Join-Path $root 'copie.zip'
Copy-Item -LiteralPath $original -Destination $copy
try {
    foreach ($case in 'manifest', 'inventory') {
        $zip = [IO.Compression.ZipFile]::Open($copy, 'Update')
        try {
            if ($case -eq 'manifest') {
                $zip.GetEntry('sbom.cdx.json').Delete()
                $null = $zip.CreateEntry('sbom.cdx.json')
            } else {
                $entry = $zip.GetEntry('SHA256SUMS')
                $reader = [IO.StreamReader]::new($entry.Open())
                try { $sums = $reader.ReadToEnd() } finally { $reader.Dispose() }
                $entry.Delete()
                $writer = [IO.StreamWriter]::new($zip.CreateEntry('SHA256SUMS').Open())
                try {
                    $writer.Write(($sums -replace '^\w{64}', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'))
                } finally { $writer.Dispose() }
            }
        } finally { $zip.Dispose() }
        $digest = (Get-FileHash -LiteralPath $copy).Hash
        $failure = Test-Case "refus-$case" $copy 1 $case @('-ExpectedSha256', $digest)
        if ($case -eq 'inventory' -and $failure.error -notmatch 'SBOM') {
            throw 'SBOM vide sans diagnostic exploitable'
        }
    }
} finally { [IO.File]::Delete($copy) }
if ((Get-FileHash -LiteralPath $original).Hash -ne $initial) { throw 'ZIP original modifié' }

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Binary,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$GhidraHome = $env:GHIDRA_INSTALL_DIR,
    [string]$RetkExecutable,
    [switch]$Force,
    [ValidateRange(1, 1000000)][int]$MaxFunctions = 100000,
    [ValidateRange(1, 1048576)][int]$MaxPseudocodeChars = 65536,
    [ValidateRange(1, 300)][int]$TimeoutSeconds = 30
)

$ErrorActionPreference = 'Stop'
$binaryPath = (Resolve-Path -LiteralPath $Binary).Path
if ((Get-Item -LiteralPath $binaryPath).PSIsContainer) {
    throw 'Binary must be a file.'
}
if ([string]::IsNullOrWhiteSpace($GhidraHome)) {
    throw 'Set GHIDRA_INSTALL_DIR or pass -GhidraHome.'
}
$ghidraHomePath = (Resolve-Path -LiteralPath $GhidraHome).Path
$headless = Join-Path (Join-Path $ghidraHomePath 'support') 'analyzeHeadless.bat'
if (-not (Test-Path -LiteralPath $headless -PathType Leaf)) {
    throw "analyzeHeadless.bat was not found under $ghidraHomePath."
}

$ghidraScripts = Join-Path $PSScriptRoot 'ghidra'
$mergeScript = Join-Path $PSScriptRoot 'retk-ghidra-merge.py'
$python = (Get-Command python -ErrorAction Stop).Source
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('retk-ghidra-' + [guid]::NewGuid().ToString('N'))
$projectRoot = Join-Path $tempRoot 'project'
$ghidraReport = Join-Path $tempRoot 'ghidra.json'
$retkReport = Join-Path $tempRoot 'retk.json'
$outputPath = [System.IO.Path]::GetFullPath($OutputPath)
$resolvedOutput = $outputPath
if (Test-Path -LiteralPath $outputPath) {
    if ((Get-Item -LiteralPath $outputPath).PSIsContainer) {
        throw 'OutputPath must be a file path.'
    }
    $resolvedOutput = (Resolve-Path -LiteralPath $outputPath).Path
}
if ([string]::Equals($resolvedOutput, $binaryPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputPath must be different from Binary.'
}
if ((Test-Path -LiteralPath $outputPath) -and -not $Force) {
    throw 'OutputPath already exists; pass -Force to replace it.'
}
$retkPath = $null
if (-not [string]::IsNullOrWhiteSpace($RetkExecutable)) {
    $retkPath = (Resolve-Path -LiteralPath $RetkExecutable).Path
    if ([string]::Equals($retkPath, $binaryPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'RetkExecutable must be different from Binary.'
    }
    if ([string]::Equals($retkPath, $resolvedOutput, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'OutputPath must be different from RetkExecutable.'
    }
}

New-Item -ItemType Directory -Path $tempRoot | Out-Null
try {
    $headlessArgs = @(
        $projectRoot,
        'RETK',
        '-import',
        $binaryPath,
        '-scriptPath',
        $ghidraScripts,
        '-postScript',
        'ExportRetk.java',
        $ghidraReport,
        $binaryPath,
        $MaxFunctions.ToString([Globalization.CultureInfo]::InvariantCulture),
        $MaxPseudocodeChars.ToString([Globalization.CultureInfo]::InvariantCulture),
        $TimeoutSeconds.ToString([Globalization.CultureInfo]::InvariantCulture),
        '-deleteProject'
    )
    & $headless @headlessArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Ghidra analyzeHeadless exited with code $LASTEXITCODE."
    }
    if (-not (Test-Path -LiteralPath $ghidraReport -PathType Leaf)) {
        throw 'Ghidra completed without producing its export file.'
    }

    $mergeArgs = @(
        $mergeScript,
        '--binary',
        $binaryPath,
        '--ghidra-report',
        $ghidraReport,
        '--output',
        $outputPath
    )
    if (-not [string]::IsNullOrWhiteSpace($RetkExecutable)) {
        & $retkPath analyze $binaryPath --json $retkReport
        if ($LASTEXITCODE -ne 0) {
            throw "RETK analyze exited with code $LASTEXITCODE."
        }
        $mergeArgs += @('--retk-report', $retkReport)
    }
    if ($Force) {
        $mergeArgs += '--force'
    }

    & $python @mergeArgs
    if ($LASTEXITCODE -ne 0) {
        throw "The report merger exited with code $LASTEXITCODE."
    }
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force
    }
}

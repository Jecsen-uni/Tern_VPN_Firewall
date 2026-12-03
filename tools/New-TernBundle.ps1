#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'TernBundleFiles.psd1')
$project = Split-Path -Parent $PSScriptRoot
if (!$OutputDirectory) { $OutputDirectory = Join-Path $project 'dist' }
$directory = [IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory))
$destination = Join-Path $directory.FullName 'Tern-Windows.zip'
if (Test-Path -LiteralPath $destination) { throw "A bundle already exists at $destination. Choose a new output directory." }

$partial = Join-Path $directory.FullName ([guid]::NewGuid().ToString('N') + '.partial')
try {
    $stream = [IO.File]::Open($partial, [IO.FileMode]::CreateNew)
    try {
        $archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($file in $manifest.Files) {
                $source = Join-Path $project $file
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $source, $file)
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
    [IO.File]::Move($partial, $destination)
} finally {
    if ([IO.File]::Exists($partial)) { [IO.File]::Delete($partial) }
}

Write-Host "Built $destination"
Write-Host "SHA-256 $((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash)"
$destination

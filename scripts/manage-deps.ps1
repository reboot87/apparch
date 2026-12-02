param(
  [ValidateSet('plan', 'install', 'update', 'list')]
  [string]$Action = 'plan',
  [string]$Triplet = 'x64-mingw-static',
  # Manifest features to enable. Keep this in sync with vcpkg.json.
  # Crashpad is not available in vcpkg; use manage-conan.ps1 for that backend.
  [string[]]$Features = @('sqlite'),
  [switch]$Execute
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot

$vcpkg = $env:VCPKG_ROOT
if (-not $vcpkg) {
  $fallback = 'C:\2022\VC\vcpkg\vcpkg.exe'
  if (Test-Path $fallback) { $vcpkg = $fallback }
}
if (-not $vcpkg -or -not (Test-Path $vcpkg)) {
  Write-Host 'VCPKG_ROOT is not set and no vcpkg.exe was found.' -ForegroundColor Red
  exit 1
}

Push-Location $root

function Invoke-DepsCommand {
  param([string[]]$Parts)
  Write-Host ('> ' + ($Parts -join ' '))
  if ($Execute) {
    & $Parts[0] @($Parts[1..($Parts.Length - 1)])
    $code = $LASTEXITCODE
    if ($code -ne 0) {
      Write-Host ('Command failed with exit code ' + $code) -ForegroundColor Red
    }
  }
}

$exe = if ($vcpkg -match 'vcpkg\.exe$') { $vcpkg } else { Join-Path $vcpkg 'vcpkg.exe' }
$featureArgs = @($Features | Where-Object { $_ } | ForEach-Object { "--feature=$_" })

switch ($Action) {
  'plan' {
    Write-Host 'Planned dependency commands (add -Execute to run):'
    Write-Host ''
    Invoke-DepsCommand (@($exe, 'install', '--triplet', $Triplet) + $featureArgs)
    Invoke-DepsCommand @($exe, 'list', '--triplet', $Triplet)
    Write-Host ''
    Write-Host 'Version baseline is pinned in vcpkg.json (builtin-baseline).'
    Write-Host 'To bump it, run: manage-deps.ps1 -Action update -Execute'
    Write-Host 'Crashpad has no vcpkg port: use manage-conan.ps1 -Options with_crashpad=True.'
  }
  'install' {
    Invoke-DepsCommand (@($exe, 'install', '--triplet', $Triplet) + $featureArgs)
  }
  'update' {
    Write-Host 'Refreshing the baseline, then review the vcpkg.json diff before committing.' -ForegroundColor Yellow
    Invoke-DepsCommand @($exe, 'x-update-baseline')
  }
  'list' {
    Invoke-DepsCommand @($exe, 'list', '--triplet', $Triplet)
  }
}

Pop-Location

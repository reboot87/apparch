param(
  [ValidateSet('plan', 'install', 'profile', 'list')]
  [string]$Action = 'plan',
  [string]$Profile = 'cmake/conan-profile-mingw.txt',
  [switch]$Execute
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root

function Invoke-ConanCommand {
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

switch ($Action) {
  'plan' {
    Write-Host 'Planned Conan commands (add -Execute to run):'
    Write-Host ''
    Invoke-ConanCommand @('conan', 'profile', 'detect', '--force', '--name=mingw')
    Invoke-ConanCommand @('conan', 'install', '.', '-pr:h', $Profile, '-pr:b', 'default',
      '-o', 'with_sqlite=True', '--build=missing', '-of', 'build/conan')
    Write-Host ''
    Write-Host 'Conan options are declared in conanfile.py; versions resolve from ConanCenter.'
  }
  'install' {
    Invoke-ConanCommand @('conan', 'install', '.', '-pr:h', $Profile, '-pr:b', 'default',
      '-o', 'with_sqlite=True', '--build=missing', '-of', 'build/conan')
  }
  'profile' {
    Write-Host ('Profile template: ' + $Profile)
    Get-Content -Path $Profile
  }
  'list' {
    Invoke-ConanCommand @('conan', 'list', '*')
  }
}

Pop-Location

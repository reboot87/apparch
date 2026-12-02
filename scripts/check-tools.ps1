$ErrorActionPreference = 'Continue'

function Get-ToolRow {
  param([string]$Name)
  $cmd = Get-Command $Name -ErrorAction SilentlyContinue
  if ($cmd) {
    [PSCustomObject]@{ Tool = $Name; Status = 'OK'; Detail = $cmd.Source }
  } else {
    [PSCustomObject]@{ Tool = $Name; Status = 'MISSING'; Detail = '-' }
  }
}

$names = @(
  'cmake',
  'ninja',
  'x86_64-w64-mingw32-gcc',
  'x86_64-w64-mingw32-g++',
  'cl',
  'clang-cl',
  'vcpkg',
  'wsl'
)

$rows = foreach ($name in $names) { Get-ToolRow -Name $name }

$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = $null
if (Test-Path $vswhere) {
  $vsPath = & $vswhere -latest -property installationPath -format value 2>$null
}
if ($vsPath) {
  $rows += [PSCustomObject]@{ Tool = 'Visual Studio 2022'; Status = 'OK'; Detail = $vsPath }

  $vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvarsall.bat'
  $rows += [PSCustomObject]@{ Tool = 'vcvarsall.bat'; Status = $(if (Test-Path $vcvars) { 'OK' } else { 'MISSING' }); Detail = $vcvars }

  $vcpkgExe = Join-Path $vsPath 'VC\vcpkg\vcpkg.exe'
  $rows += [PSCustomObject]@{ Tool = 'vcpkg.exe'; Status = $(if (Test-Path $vcpkgExe) { 'OK' } else { 'MISSING' }); Detail = $vcpkgExe }

  $arm64Cl = Get-ChildItem (Join-Path $vsPath 'VC\Tools\MSVC\*\bin\Hostx64\arm64\cl.exe') -ErrorAction SilentlyContinue | Select-Object -First 1
  $rows += [PSCustomObject]@{ Tool = 'MSVC ARM64 toolset'; Status = $(if ($arm64Cl) { 'OK' } else { 'MISSING' }); Detail = $(if ($arm64Cl) { $arm64Cl.FullName } else { '-' }) }
} else {
  $rows += [PSCustomObject]@{ Tool = 'Visual Studio 2022'; Status = 'MISSING'; Detail = '-' }
}

$ndkPath = $env:ANDROID_NDK
$ndkStatus = 'MISSING'
if ($ndkPath -and (Test-Path (Join-Path $ndkPath 'build/cmake/android.toolchain.cmake'))) {
  $ndkStatus = 'OK'
}
if (-not $ndkPath) { $ndkPath = '-' }
$rows += [PSCustomObject]@{ Tool = 'ANDROID_NDK'; Status = $ndkStatus; Detail = $ndkPath }

$rows | Format-Table -AutoSize

Write-Host ''
Write-Host 'Ready now: windows-x64-mingw, windows-x64-msvc, windows-x86-msvc'
Write-Host 'Needs MSVC ARM64 toolset: windows-arm64-msvc'
Write-Host 'Needs Android NDK: android-arm64'
Write-Host 'Needs a WSL distro: linux-x64, linux-arm64'

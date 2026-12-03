param(
  [ValidateSet('all', 'windows-x64-mingw', 'windows-x64-msvc-ninja', 'windows-x86-msvc-ninja', 'windows-arm64-msvc-ninja', 'windows-x64-msvc', 'windows-x86-msvc', 'windows-arm64-msvc', 'linux-x64', 'linux-arm64', 'android-arm64')]
  [string]$Preset = 'all',
  [switch]$SkipTests,
  [switch]$Reconfigure
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot

$all = @('windows-x64-mingw', 'windows-x64-msvc-ninja', 'windows-x86-msvc-ninja', 'windows-arm64-msvc-ninja', 'linux-x64', 'linux-arm64', 'android-arm64')
$targets = if ($Preset -eq 'all') { $all } else { @($Preset) }
$results = @()

function Invoke-Step {
  param([string]$Exe, [string[]]$Arguments, [string]$WorkDir)
  & $Exe @Arguments 2>&1 | ForEach-Object { Write-Host $_ }
  if ($LASTEXITCODE -ne 0) {
    throw "$Exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
  }
}

foreach ($target in $targets) {
  Write-Host ''
  Write-Host "=== $target ===" -ForegroundColor Cyan
  $buildDir = Join-Path $root "build/$target"

  if ($Reconfigure -and (Test-Path $buildDir)) {
    Remove-Item -Recurse -Force $buildDir
  }

  try {
    if ($target -like '*msvc*') {
      $vcArch = switch ($target) {
        { $_ -like 'windows-x64-msvc*' } { 'x64' }
        { $_ -like 'windows-x86-msvc*' } { 'x86' }
        { $_ -like 'windows-arm64-msvc*' } { 'arm64' }
      }
      $vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
      $vsPath = $null
      if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -property installationPath -format value 2>$null
      }
      $vcvars = $null
      if ($vsPath) { $vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvarsall.bat' }
      if (-not $vcvars -or -not (Test-Path $vcvars)) {
        Write-Host 'SKIP: Visual Studio 2022 with VCTools not found.' -ForegroundColor Yellow
        $results += [PSCustomObject]@{ Preset = $target; Result = 'SKIP' }
        continue
      }
      if ($vcArch -eq 'arm64') {
        $arm64Cl = Get-ChildItem (Join-Path $vsPath 'VC\Tools\MSVC\*\bin\Hostx64\arm64\cl.exe') -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $arm64Cl) {
          Write-Host 'SKIP: MSVC ARM64 build tools are not installed.' -ForegroundColor Yellow
          $results += [PSCustomObject]@{ Preset = $target; Result = 'SKIP' }
          continue
        }
      }
      $cmd = "`"$vcvars`" $vcArch && cmake --preset $target && cmake --build --preset $target"
      if (-not $SkipTests -and $vcArch -ne 'arm64') {
        $cmd += " && ctest --test-dir `"$buildDir`" --output-on-failure"
      }
      & cmd.exe /c $cmd
      if ($LASTEXITCODE -ne 0) { throw "MSVC $vcArch build failed with exit code $LASTEXITCODE" }
    }
    elseif ($target -like 'linux-*') {
      # Linux and macOS are built by .github/workflows/ci.yml; this script only
      # covers what the local machine can run.
      Write-Host 'SKIP: built in CI, or run inside WSL with:' -ForegroundColor Yellow
      $wslPath = $root -replace '\\', '/' -replace '^([A-Za-z]):', '/mnt/$1'
      Write-Host "  cd $wslPath"
      Write-Host "  cmake --preset $target && cmake --build --preset $target"
      if ($target -eq 'linux-x64' -and -not $SkipTests) {
        Write-Host "  ctest --test-dir build/$target --output-on-failure"
      }
      $results += [PSCustomObject]@{ Preset = $target; Result = 'SKIP' }
      continue
    }
    elseif ($target -eq 'android-arm64') {
      if (-not $env:ANDROID_NDK -or -not (Test-Path (Join-Path $env:ANDROID_NDK 'build/cmake/android.toolchain.cmake'))) {
        Write-Host 'SKIP: set ANDROID_NDK to a valid NDK path.' -ForegroundColor Yellow
        $results += [PSCustomObject]@{ Preset = $target; Result = 'SKIP' }
        continue
      }
      Invoke-Step -Exe 'cmake' -Arguments @('--preset', $target) -WorkDir $root
      Invoke-Step -Exe 'cmake' -Arguments @('--build', '--preset', $target) -WorkDir $root
      Write-Host 'Cross build done; tests require an Android device/emulator.' -ForegroundColor Yellow
    }
    else {
      Invoke-Step -Exe 'cmake' -Arguments @('--preset', $target) -WorkDir $root
      Invoke-Step -Exe 'cmake' -Arguments @('--build', '--preset', $target) -WorkDir $root
      if (-not $SkipTests) {
        & ctest --test-dir $buildDir --output-on-failure 2>&1 | ForEach-Object { Write-Host $_ }
        if ($LASTEXITCODE -ne 0) { throw 'ctest failed' }
      }
    }
    $results += [PSCustomObject]@{ Preset = $target; Result = 'OK' }
  }
  catch {
    Write-Host "FAIL: $($_.Exception.Message)" -ForegroundColor Red
    $results += [PSCustomObject]@{ Preset = $target; Result = 'FAIL' }
  }
}

Write-Host ''
$results | Format-Table -AutoSize
if ($results.Result -contains 'FAIL') { exit 1 }

param([switch]$Execute)

$commands = @(
  'winget install --id Kitware.CMake -e --accept-source-agreements --accept-package-agreements',
  'winget install --id Ninja-build.Ninja -e --accept-source-agreements --accept-package-agreements',
  'winget install --id LLVM.LLVM -e --accept-source-agreements --accept-package-agreements',
  'winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"',
  'wsl --install -d Ubuntu-24.04'
)

Write-Host 'Planned commands (nothing is executed unless -Execute is given):'
foreach ($cmd in $commands) {
  Write-Host "  $cmd"
}

Write-Host ''
Write-Host 'Manual steps:'
Write-Host '  Android NDK: download from developer.android.com/ndk, then set ANDROID_NDK.'
Write-Host '  MinGW-w64: MSYS2 pacman -S mingw-w64-x86_64-toolchain (or use existing Strawberry Perl GCC).'
Write-Host '  Verify winget IDs first with: winget search <name>'

if ($Execute) {
  Write-Host ''
  Write-Host 'Executing installations...' -ForegroundColor Yellow
  foreach ($cmd in $commands) {
    Write-Host "> $cmd"
    Invoke-Expression $cmd
  }
}

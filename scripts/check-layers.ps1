$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'src'
$srcFull = [System.IO.Path]::GetFullPath($src)

# Rank = dependency depth. Layers sharing a rank are siblings and must not
# depend on each other: the root CMakeLists links platform and domain only
# against foundation, so a domain -> platform include would compile locally
# only because both sit under the same include root.
$rank = @{
  'foundation'  = 0
  'platform'    = 1
  'domain'      = 1
  'application' = 2
  'ui'          = 3
}

# Target names that belong to a layer, so the link graph is checked as well as
# the include graph. apparch_crash lives in src/platform.
$targetLayerMap = @{
  'apparch_foundation'  = 'foundation'
  'apparch_platform'    = 'platform'
  'apparch_crash'       = 'platform'
  'apparch_domain'      = 'domain'
  'apparch_application' = 'application'
  'apparch_ui'          = 'ui'
}

$violations = @()

function Get-LayerOfPath {
  param([string]$Path)
  if (-not $Path.StartsWith($srcFull, [System.StringComparison]::OrdinalIgnoreCase)) {
    return $null
  }
  $relative = $Path.Substring($srcFull.Length) -replace '^[\\/]+', ''
  $segment = ($relative -split '[\\/]')[0]
  if ($rank.ContainsKey($segment)) { return $segment }
  return $null
}

# --- include graph -----------------------------------------------------------
$includeRegex = [regex]'^\s*#include\s+"([^"]+)"'

foreach ($layer in $rank.Keys) {
  $dir = Join-Path $src $layer
  if (-not (Test-Path $dir)) { continue }

  $files = Get-ChildItem -Path $dir -Recurse -File -Include '*.hpp', '*.cpp'
  foreach ($file in $files) {
    $text = Get-Content -Path $file.FullName -Raw
    foreach ($match in $includeRegex.Matches($text)) {
      $include = $match.Groups[1].Value

      # Resolve both ways: against the include root (src/), which is how project
      # headers are spelled, and against the file's own directory so that a
      # relative "../platform/x.hpp" cannot slip past the check.
      $candidates = @(
        [System.IO.Path]::GetFullPath((Join-Path $src $include)),
        [System.IO.Path]::GetFullPath((Join-Path $file.DirectoryName $include))
      )

      foreach ($candidate in $candidates) {
        $resolved = Get-LayerOfPath $candidate
        if ($null -eq $resolved) { continue }
        if ($resolved -eq $layer) { continue }
        if ($rank[$resolved] -ge $rank[$layer]) {
          $relative = $file.FullName.Substring($root.Length + 1)
          $violations += "$relative -> $resolved/ (include)"
          break
        }
      }
    }
  }
}

# --- CMake link graph --------------------------------------------------------
# A dependency may only point at a strictly lower layer, or at its own layer.
# Without this, someone can wire apparch_foundation against apparch_platform and
# the include check would still pass.
$linkRegex = [regex]'target_link_libraries\s*\(\s*([^\s\)]+)([^\)]*)\)'

$cmakeFiles = Get-ChildItem -Path $root -Recurse -File -Filter 'CMakeLists.txt' |
  Where-Object { $_.FullName -notmatch '[\\/]build[\\/]' }

foreach ($cmakeFile in $cmakeFiles) {
  $text = Get-Content -Path $cmakeFile.FullName -Raw
  foreach ($match in $linkRegex.Matches($text)) {
    $owner = $match.Groups[1].Value
    if (-not $targetLayerMap.ContainsKey($owner)) { continue }
    $ownerLayer = $targetLayerMap[$owner]

    $tokens = $match.Groups[2].Value -split '\s+'
    foreach ($token in $tokens) {
      if ([string]::IsNullOrWhiteSpace($token)) { continue }
      if ($token -in @('PUBLIC', 'PRIVATE', 'INTERFACE', 'LINK_PUBLIC', 'LINK_PRIVATE')) {
        continue
      }
      if (-not $targetLayerMap.ContainsKey($token)) { continue }
      $depLayer = $targetLayerMap[$token]
      if ($depLayer -eq $ownerLayer) { continue }
      if ($rank[$depLayer] -ge $rank[$ownerLayer]) {
        $relative = $cmakeFile.FullName.Substring($root.Length + 1)
        $violations += "$relative : $owner -> $token (link)"
      }
    }
  }
}

if ($violations.Count -gt 0) {
  Write-Host 'Layer violations found:' -ForegroundColor Red
  $violations | Sort-Object -Unique | ForEach-Object { Write-Host "  $_" }
  exit 1
}

Write-Host 'Layer dependency check passed.'

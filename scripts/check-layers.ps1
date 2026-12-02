$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'src'

# Lower index = lower layer. A file may only include layers with a smaller index.
$layers = @('foundation', 'platform', 'domain', 'application', 'ui')
$index = @{}
for ($i = 0; $i -lt $layers.Count; $i++) {
  $index[$layers[$i]] = $i
}

$violations = @()

foreach ($layer in $layers) {
  $dir = Join-Path $src $layer
  if (-not (Test-Path $dir)) { continue }

  $files = Get-ChildItem -Path $dir -Recurse -File -Include '*.hpp', '*.cpp'
  foreach ($file in $files) {
    $text = Get-Content -Path $file.FullName -Raw
    $matches = [regex]::Matches($text, '^\s*#include\s+"([a-z_]+)/')
    foreach ($match in $matches) {
      $target = $match.Groups[1].Value
      if (-not $index.ContainsKey($target)) { continue }
      if ($index[$target] -ge $index[$layer]) {
        $relative = $file.FullName.Substring($root.Length + 1)
        $violations += "$relative -> $target/ (same or higher layer)"
      }
    }
  }
}

if ($violations.Count -gt 0) {
  Write-Host 'Layer violations found:' -ForegroundColor Red
  $violations | ForEach-Object { Write-Host "  $_" }
  exit 1
}

Write-Host 'Layer dependency check passed.'

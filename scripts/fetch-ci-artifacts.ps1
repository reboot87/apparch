param(
  # Empty = the newest ci run on the current branch.
  [string]$RunId,
  [string]$OutDir = 'artifacts',
  [switch]$Open
)

# Pulls the crash reports and symbol archives CI produced, then prints where
# they landed.
#
# The CI matrix compiles on compilers this machine cannot run (MSVC, Linux,
# macOS, Android, Crashpad) and uploads the dump + HTML report from a real
# crash. Downloading them closes the loop: build in CI, inspect locally.

$ErrorActionPreference = 'Stop'

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
  throw 'gh (GitHub CLI) is required: https://cli.github.com'
}

if (-not $RunId) {
  $RunId = gh run list --workflow ci.yml --limit 1 --json databaseId --jq '.[0].databaseId'
  if (-not $RunId) { throw 'no ci run found for this repository' }
}

Write-Host "Run: $RunId"
# PowerShell 5.1 re-splits quoted native arguments, so format in PowerShell
# instead of passing a jq expression with embedded quotes to gh.
$meta = gh run view $RunId --json displayTitle,status,conclusion,headSha | ConvertFrom-Json
$sha = if ($meta.headSha.Length -ge 7) { $meta.headSha.Substring(0, 7) } else { $meta.headSha }
Write-Host "  $($meta.status) / $($meta.conclusion)  $sha  $($meta.displayTitle)"

$dest = Join-Path $OutDir $RunId
if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
New-Item -ItemType Directory -Force -Path $dest | Out-Null

gh run download $RunId --dir $dest
if ($LASTEXITCODE -ne 0) {
  Write-Host 'No artifacts available (the run may still be going or produced none).' -ForegroundColor Yellow
  exit 0
}

$reports = Get-ChildItem -Path $dest -Recurse -Include '*.html', '*.dmp', '*.json' -File |
  Sort-Object FullName
if ($reports.Count -eq 0) {
  Write-Host 'Artifacts downloaded, but no crash report was found.' -ForegroundColor Yellow
  exit 0
}

Write-Host ''
Write-Host "Downloaded to $((Resolve-Path $dest).Path):" -ForegroundColor Cyan
$reports | ForEach-Object {
  $size = '{0,8:N0} B' -f $_.Length
  Write-Host ("  {0}  {1}" -f $size, $_.FullName.Substring((Resolve-Path $dest).Path.Length + 1))
}

$html = $reports | Where-Object { $_.Extension -eq '.html' } | Select-Object -First 1
if ($html) {
  Write-Host ''
  Write-Host "Open this report: $($html.FullName)" -ForegroundColor Green
  if ($Open) { Start-Process $html.FullName }
}

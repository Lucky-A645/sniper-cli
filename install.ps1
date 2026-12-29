$ErrorActionPreference = 'Stop'

$TarballUrl = 'https://github.com/Lucky-A645/sniper-cli/releases/latest/download/sniper-cli.tgz'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  throw "Node.js 20+ is required, but 'node' was not found on PATH. Install it from https://nodejs.org."
}

$NodeVersion = (& node -v).Trim()
$NodeMajor = [int]((& node -p "process.versions.node.split('.')[0]").Trim())
if ($NodeMajor -lt 20) {
  throw "Node.js 20+ is required (found $NodeVersion). Upgrade Node.js from https://nodejs.org."
}

if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
  throw "'npm' was not found on PATH. Reinstall Node.js 20+ with npm from https://nodejs.org."
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sniper-cli-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir | Out-Null
$TmpTgz = Join-Path $TmpDir 'sniper-cli.tgz'

try {
  Invoke-WebRequest -Uri $TarballUrl -OutFile $TmpTgz -UseBasicParsing
  & npm install -g $TmpTgz
  if ($LASTEXITCODE -ne 0) {
    throw "sniper-cli installation failed (npm exit code $LASTEXITCODE)."
  }
} finally {
  Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}

Write-Host "Installed sniper-cli v0.3.0 — Run: sniper"

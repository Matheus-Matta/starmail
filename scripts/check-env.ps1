$ErrorActionPreference = 'Stop'

$workspace = Split-Path -Parent $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
if (Test-Path $cargoBin) {
    $env:Path = "$cargoBin;$env:Path"
}

function Show-Version {
    param([string]$Name, [scriptblock]$Command)
    try {
        $value = & $Command 2>&1 | Select-Object -First 1
        Write-Host ("[ok] {0}: {1}" -f $Name, $value)
    }
    catch {
        Write-Host ("[missing] {0}" -f $Name) -ForegroundColor Red
        $script:failed = $true
    }
}

$failed = $false
Show-Version 'git' { git --version }
Show-Version 'docker' { docker --version }
Show-Version 'docker compose' { docker compose version }
Show-Version 'node' { node --version }
Show-Version 'npm' { npm --version }
Show-Version 'rustc' { rustc --version }
Show-Version 'cargo' { cargo --version }
Show-Version 'python' { python --version }

$repositories = @(
    @{ Name = 'Bulwark'; Path = (Join-Path $workspace 'bulwark'); ExpectedBranch = 'starmail/enterprise' },
    @{ Name = 'Stalwart'; Path = (Join-Path $workspace 'stalwart'); ExpectedBranch = 'starmail/oss-enterprise' }
)

foreach ($repository in $repositories) {
    if (-not (Test-Path (Join-Path $repository.Path '.git'))) {
        Write-Host ("[missing] {0} repository" -f $repository.Name) -ForegroundColor Red
        $failed = $true
        continue
    }

    $branch = git -C $repository.Path branch --show-current
    $commit = git -C $repository.Path rev-parse --short HEAD
    $marker = if ($branch -eq $repository.ExpectedBranch) { 'ok' } else { 'warn' }
    Write-Host ("[{0}] {1}: {2} at {3}" -f $marker, $repository.Name, $branch, $commit)
}

$nodeModules = Join-Path $workspace 'bulwark\node_modules'
if (Test-Path $nodeModules) {
    Write-Host '[ok] Bulwark dependencies installed'
}
else {
    Write-Host '[missing] Run npm ci in bulwark/' -ForegroundColor Red
    $failed = $true
}

$envFile = Join-Path $workspace 'bulwark\.env.local'
if (Test-Path $envFile) {
    Write-Host '[ok] Bulwark local environment configured'
}
else {
    Write-Host '[missing] bulwark/.env.local' -ForegroundColor Red
    $failed = $true
}

if ($failed) {
    exit 1
}

Write-Host 'Environment is ready.' -ForegroundColor Green

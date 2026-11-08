param(
    [ValidateSet('go', 'rust', 'all')]
    [string]$Language = 'all'
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    throw 'winget is required. Install/update App Installer from Microsoft Store, then rerun this command.'
}

$packages = switch ($Language) {
    'go'   { @(@{ Id = 'GoLang.Go'; Name = 'Go' }) }
    'rust' { @(@{ Id = 'Rustlang.Rustup'; Name = 'Rust (rustup) and Cargo' }) }
    default { @(@{ Id = 'GoLang.Go'; Name = 'Go' }, @{ Id = 'Rustlang.Rustup'; Name = 'Rust (rustup) and Cargo' }) }
}

foreach ($package in $packages) {
    Write-Host "Installing $($package.Name) with winget..."
    & winget install --id $package.Id --exact --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) {
        throw "winget failed to install $($package.Name) (exit code $LASTEXITCODE)."
    }
}

Write-Host 'Installation complete. Open a new terminal so PATH changes take effect.'

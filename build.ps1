param([switch]$OneDir)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$python = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
if (!(Test-Path -LiteralPath $python)) {
    throw 'Create .venv and install requirements.txt before building Signflow.'
}
& $python tools/setup_signer.py
if ($LASTEXITCODE) { throw 'Tool setup failed' }
& cargo build --locked --manifest-path apple/Cargo.toml
if ($LASTEXITCODE) { throw 'Account component failed' }

$mode = if ($OneDir) { '--onedir' } else { '--onefile' }
$bundle = @(
    '--noconfirm', $mode, '--windowed', '--name', 'Signflow',
    '--icon', 'assets/Signflow.ico',
    '--add-data', 'assets/Signflow.ico;assets',
    '--add-binary', 'apple/target/debug/ipa-account.exe;.',
    '--add-binary', '.venv/Scripts/ios.exe;.',
    '--add-binary', '.venv/Scripts/zsign.exe;.',
    '--add-data', 'app/storage/migrations;app/storage/migrations',
    '--hidden-import', 'sqlalchemy.dialects.sqlite',
    '--hidden-import', 'alembic.ddl.sqlite',
    '--exclude-module', 'tkinter',
    '--exclude-module', 'tkinterdnd2',
    '--exclude-module', 'PySide6.QtWebEngineCore'
)
if ((Test-Path -LiteralPath 'THIRD_PARTY_NOTICES.md') -and (Test-Path -LiteralPath 'licenses')) {
    $bundle += @('--add-data', 'THIRD_PARTY_NOTICES.md;.', '--add-data', 'licenses;licenses')
} else {
    Write-Warning 'Third-party notices are not yet present. This build is for local verification only.'
}
$bundle += 'desktop.py'
& $python -m PyInstaller @bundle
if ($LASTEXITCODE) { throw 'PyInstaller failed' }

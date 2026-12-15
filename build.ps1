$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
& .venv/Scripts/python.exe tools/setup_signer.py
if ($LASTEXITCODE) { throw 'Tool setup failed' }
& cargo build --locked --manifest-path apple/Cargo.toml
if ($LASTEXITCODE) { throw 'Account component failed' }
& .venv/Scripts/python.exe -m PyInstaller --noconfirm --onefile --windowed --name Signflow --collect-data tkinterdnd2 --add-binary 'apple/target/debug/ipa-account.exe;.' --add-binary '.venv/Scripts/ios.exe;.' --add-binary '.venv/Scripts/zsign.exe;.' --add-data 'app/migrations;app/migrations' --hidden-import sqlalchemy.dialects.sqlite --hidden-import alembic.ddl.sqlite desktop.py
if ($LASTEXITCODE) { throw 'PyInstaller failed' }

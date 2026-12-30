param(
    [switch]$OneDir,
    [switch]$AllowMissingNotices
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Push-Location $PSScriptRoot
try {
    $python = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
    if (!(Test-Path -LiteralPath $python)) {
        throw 'Create .venv and install requirements.txt before building Signflow.'
    }
    & $python tools/setup_signer.py
    if ($LASTEXITCODE) { throw 'Tool setup failed' }
    & cargo build --release --locked --manifest-path apple/Cargo.toml
    if ($LASTEXITCODE) { throw 'Account component failed' }

    $hasNotices = (Test-Path -LiteralPath 'THIRD_PARTY_NOTICES.md') -and (Test-Path -LiteralPath 'licenses')
    if (-not $hasNotices) {
        if (-not $AllowMissingNotices) {
            throw 'THIRD_PARTY_NOTICES.md or licenses directory is missing. Pass -AllowMissingNotices for local-only verification builds.'
        }
        Write-Warning 'Third-party notices are not present. Building for local verification only.'
    }

    $workDir = Join-Path $PSScriptRoot 'build\pyinstaller'
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null
    $specPath = Join-Path $PSScriptRoot 'build\Signflow.spec'
    $specContent = @'
# -*- mode: python ; coding: utf-8 -*-

import os
from pathlib import Path, PurePosixPath

root = Path(os.environ['SIGNFLOW_ROOT'])
one_dir = os.environ.get('SIGNFLOW_ONEDIR') == '1'

datas = [
    (str(root / 'assets' / 'Signflow.ico'), 'assets'),
]
migrations_root = root / 'app' / 'storage' / 'migrations'
for migration_file in sorted(migrations_root.rglob('*')):
    if (
        migration_file.is_file()
        and '__pycache__' not in migration_file.parts
        and migration_file.suffix != '.pyc'
    ):
        datas.append(
            (str(migration_file), migration_file.parent.relative_to(root).as_posix())
        )

notices = root / 'THIRD_PARTY_NOTICES.md'
licenses = root / 'licenses'
if notices.is_file() and licenses.is_dir():
    datas.extend([
        (str(notices), '.'),
        (str(licenses), 'licenses'),
    ])

a = Analysis(
    [str(root / 'desktop.py')],
    pathex=[str(root)],
    binaries=[
        (str(root / 'apple' / 'target' / 'release' / 'ipa-account.exe'), '.'),
        (str(root / '.venv' / 'Scripts' / 'ios.exe'), '.'),
        (str(root / '.venv' / 'Scripts' / 'zsign.exe'), '.'),
    ],
    datas=datas,
    hiddenimports=['sqlalchemy.dialects.sqlite', 'alembic.ddl.sqlite'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'tkinter',
        'tkinterdnd2',
        'PySide6.QtWebEngineCore',
        'pygments',
        'setuptools',
        'pkg_resources',
        'pytest',
        '_pytest',
        'pluggy',
        'iniconfig',
        'pydoc',
        'pydoc_data',
    ],
    noarchive=False,
    optimize=0,
)


def _keep(entry):
    dest = entry[0].replace('\\', '/').lower()
    name = PurePosixPath(dest).name
    if name == 'opengl32sw.dll':
        return False
    if '/__pycache__/' in f'/{dest}' or name.endswith('.pyc'):
        return False
    if '/translations/' in f'/{dest}' and name.endswith('.qm'):
        if not (name.endswith('_ru.qm') or name.endswith('_en.qm')):
            return False
    return True


a.binaries = [entry for entry in a.binaries if _keep(entry)]
a.datas = [entry for entry in a.datas if _keep(entry)]

pyz = PYZ(a.pure)

if one_dir:
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name='Signflow',
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=False,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=[str(root / 'assets' / 'Signflow.ico')],
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name='Signflow',
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name='Signflow',
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        upx_exclude=[],
        runtime_tmpdir=None,
        console=False,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=[str(root / 'assets' / 'Signflow.ico')],
    )
'@
    [System.IO.File]::WriteAllText(
        $specPath,
        $specContent,
        [System.Text.UTF8Encoding]::new($false)
    )

    $prevRoot = $env:SIGNFLOW_ROOT
    $prevOneDir = $env:SIGNFLOW_ONEDIR
    try {
        $env:SIGNFLOW_ROOT = $PSScriptRoot
        $env:SIGNFLOW_ONEDIR = if ($OneDir) { '1' } else { '0' }
        & $python -m PyInstaller --noconfirm --clean --distpath dist --workpath $workDir $specPath
        if ($LASTEXITCODE) { throw 'PyInstaller failed' }
        $builtArtifact = if ($OneDir) {
            Join-Path $PSScriptRoot 'dist\Signflow\Signflow.exe'
        } else {
            Join-Path $PSScriptRoot 'dist\Signflow.exe'
        }
        if (!(Test-Path -LiteralPath $builtArtifact)) {
            throw "Expected build artifact not found: $builtArtifact"
        }
    } finally {
        if ($null -eq $prevRoot) { Remove-Item Env:SIGNFLOW_ROOT -ErrorAction SilentlyContinue } else { $env:SIGNFLOW_ROOT = $prevRoot }
        if ($null -eq $prevOneDir) { Remove-Item Env:SIGNFLOW_ONEDIR -ErrorAction SilentlyContinue } else { $env:SIGNFLOW_ONEDIR = $prevOneDir }
    }
} finally {
    Pop-Location
}

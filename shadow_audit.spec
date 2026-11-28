# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification file for ShadowAudit single-binary compilation.

Produces an optimized standalone executable (< 35 MB) with zero external Python dependency.
Bundles default policy, inventory, and scripts.
"""
import os
import sys

block_cipher = None

# Root directory of the repository
ROOT_DIR = os.path.abspath(SPECPATH)

# Bundled data directories (strictly customer-safe assets; vendor cloudflare/scripts excluded)
datas = [
    (os.path.join(ROOT_DIR, 'config'), 'config'),
    (os.path.join(ROOT_DIR, 'inventory'), 'inventory'),
    (os.path.join(ROOT_DIR, 'dashboard'), 'dashboard'),
    (os.path.join(ROOT_DIR, 'shadow_audit', 'data'), os.path.join('shadow_audit', 'data')),
    (os.path.join(ROOT_DIR, 'deploy', 'intune'), os.path.join('deploy', 'intune')),
    (os.path.join(ROOT_DIR, 'deploy', 'jamf'), os.path.join('deploy', 'jamf')),
    (os.path.join(ROOT_DIR, 'deploy', 'ansible'), os.path.join('deploy', 'ansible')),
    (os.path.join(ROOT_DIR, 'deploy', 'server'), os.path.join('deploy', 'server')),
    # NOTE: scripts/ and deploy/cloudflare/ are intentionally NOT bundled.
    # They contain vendor-only license issuance and billing webhook code.
]

# Hidden imports to ensure all dynamic / lazy-imported submodules are packaged
hiddenimports = [
    'yaml',
    'psutil',
    'cryptography',
    'cryptography.hazmat.primitives.asymmetric.ed25519',
    'cryptography.hazmat.primitives.serialization',
    'shadow_audit',
    'shadow_audit.cli',
    'shadow_audit.policy',
    'shadow_audit.aibom',
    'shadow_audit.compliance',
    'shadow_audit.consolidator',
    'shadow_audit.licensing',
    'shadow_audit.disposition',
    'shadow_audit.alerts',
    'shadow_audit.generator',
    'shadow_audit.reporting',
    'shadow_audit.server',
    'shadow_audit.auth',
    'shadow_audit.storage',
    'sqlite3',
    'shadow_audit.monitors.process_monitor',
    'shadow_audit.monitors.mcp_monitor',
    'shadow_audit.monitors.local_ai_monitor',
    'shadow_audit.monitors.extension_monitor',
    'shadow_audit.monitors.cve_monitor',
    'shadow_audit.monitors.live_watcher',
    'shadow_audit.monitors.user_homes',
    'shadow_audit.triage',
    'shadow_audit.triage.consolidator',
    'shadow_audit.triage.engine',
    'shadow_audit.triage.features',
    'shadow_audit.triage.gate',
    'shadow_audit.triage.model',
    'shadow_audit.triage.neural_core',
    'shadow_audit.triage.train',
]

# Excluded packages to minimize binary size (< 35 MB SLA)
excludes = [
    'tkinter',
    'matplotlib',
    'numpy',
    'scipy',
    'pandas',
    'IPython',
    'notebook',
    'pytest',
    'setuptools',
    # Optional GPU triage backend (shadow_audit/triage/engine.py) is never shipped in the
    # workstation binary; without these excludes PyInstaller bundles ~4.5 GB of CUDA libs.
    'torch',
    'torchvision',
    'torchaudio',
    'triton',
    'axiom_engine',
    'transformers',
]

a = Analysis(
    ['shadow_audit/__main__.py'],
    pathex=[ROOT_DIR],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

# Target executable name can be overridden via TARGET_BINARY_NAME
target_name = os.environ.get('TARGET_BINARY_NAME', 'shadow-audit-linux-x86_64')

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name=target_name,
    debug=False,
    bootloader_ignore_signals=False,
    strip=True,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

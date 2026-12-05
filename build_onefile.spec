# -*- mode: python ; coding: utf-8 -*-
"""
Build PyInstaller en mode ONE-FILE (un seul .exe).
Pour l'exposé : copie juste Mageni.exe sur clé USB.
"""

import os
from PyInstaller.utils.hooks import collect_submodules, collect_data_files

# Collecte IA (comme build.spec)
sklearn_hidden = collect_submodules('sklearn')
numpy_hidden = collect_submodules('numpy')
scipy_hidden = collect_submodules('scipy')

sklearn_data = collect_data_files('sklearn')
numpy_data = collect_data_files('numpy')
scipy_data = collect_data_files('scipy')

# Datas (fichiers à embarquer)
datas = [
    ('data/signatures/malware_signatures.txt', 'data/signatures'),
    ('data/rules/heuristic_rules.json', 'data/rules'),
    ('data/models/ai_model.pkl', 'data/models'),
]

if os.path.exists('icon.ico'):
    datas.append(('icon.ico', '.'))

datas += sklearn_data + numpy_data + scipy_data

# Hidden imports
hiddenimports = [
    # ... (copie la même liste que build.spec) ...
    'mageni_core.engine.scanner',
    'mageni_gui.app',
    # etc.
]

hiddenimports += sklearn_hidden + numpy_hidden + scipy_hidden

excludes = ['matplotlib', 'pandas', 'pytest', 'IPython']

# === ONE-FILE ===
a = Analysis(
    ['mageni_gui.py'],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,      # ← Inclus dans l'exe (pas dans COLLECT)
    a.datas,         # ← Inclus dans l'exe
    [],
    name='Mageni',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    icon='icon.ico' if os.path.exists('icon.ico') else None,
)
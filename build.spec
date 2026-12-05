# -*- mode: python ; coding: utf-8 -*-
"""
Configuration PyInstaller pour Mageni Antivirus.

Build avec IA locale (scikit-learn + numpy + scipy).
"""

import os
from PyInstaller.utils.hooks import collect_submodules, collect_data_files


# ============================================================================
# COLLECTE DES DÉPENDANCES IA (AVANT tout le reste)
# ============================================================================

print("[BUILD] Collecte des modules sklearn...")
sklearn_hidden = collect_submodules('sklearn')
sklearn_data = collect_data_files('sklearn')

print("[BUILD] Collecte des modules numpy...")
numpy_hidden = collect_submodules('numpy')
numpy_data = collect_data_files('numpy')

print("[BUILD] Collecte des modules scipy...")
scipy_hidden = collect_submodules('scipy')
scipy_data = collect_data_files('scipy')

print(f"[BUILD] sklearn : {len(sklearn_hidden)} modules, "
      f"{len(sklearn_data)} fichiers")
print(f"[BUILD] numpy   : {len(numpy_hidden)} modules")
print(f"[BUILD] scipy   : {len(scipy_hidden)} modules")


# ============================================================================
# DATAS (fichiers à embarquer)
# ============================================================================

datas = [
    ('data/signatures/malware_signatures.txt', 'data/signatures'),
    ('data/rules/heuristic_rules.json', 'data/rules'),
    ('data/models/ai_model.pkl', 'data/models'),
]

# Ajoute icon.ico si présent
if os.path.exists('icon.ico'):
    datas.append(('icon.ico', '.'))

# Ajoute les données sklearn (fichiers .pxd, .pyx, etc.)
datas += sklearn_data
datas += numpy_data
datas += scipy_data


# ============================================================================
# HIDDEN IMPORTS (modules à embarquer)
# ============================================================================

hiddenimports = [
    # === Core engine ===
    'mageni_core.engine.scanner',
    'mageni_core.engine.signature_detector',
    'mageni_core.engine.heuristic_detector',
    'mageni_core.engine.threat_analyzer',
    'mageni_core.engine.feature_extractor',
    'mageni_core.engine.ai_detector',
    
    # === Protection ===
    'mageni_core.protection.quarantine',
    'mageni_core.protection.remover',
    'mageni_core.protection.auto_actions',
    
    # === Management ===
    'mageni_core.management.database',
    'mageni_core.management.history_manager',
    'mageni_core.management.scheduler',
    
    # === Updater ===
    'mageni_core.updater.signature_updater',
    'mageni_core.updater.rules_updater',
    
    # === Monitoring ===
    'mageni_core.monitoring.usb_monitor',
    'mageni_core.monitoring.realtime_protector',
    'mageni_core.monitoring.behavior_monitor',
    
    # === Utils ===
    'mageni_core.utils.scan_cache',
    
    # === GUI ===
    'mageni_gui.app',
    'mageni_gui.theme',
    'mageni_gui.verses',
    'mageni_gui.widgets.sidebar',
    'mageni_gui.widgets.topbar',
    'mageni_gui.widgets.statusbar',
    'mageni_gui.widgets.notification',
    'mageni_gui.widgets.tray',
    'mageni_gui.views.home_view',
    'mageni_gui.views.scan_view',
    'mageni_gui.views.quarantine_view',
    'mageni_gui.views.history_view',
    'mageni_gui.views.update_view',
    'mageni_gui.views.settings_view',
    'mageni_gui.views.help_view',
    'mageni_gui.views.processes_view',
    'mageni_gui.views.threats_view',
    
    # === Dépendances externes ===
    'pystray',
    'PIL',
    'PIL.Image',
    'PIL.ImageDraw',
    'watchdog',
    'watchdog.observers',
    'watchdog.events',
    'psutil',
    'requests',
    'schedule',
    
    # === IA (imports directs) ===
    'sklearn',
    'sklearn.ensemble',
    'sklearn.tree',
    'sklearn.utils',
    'sklearn.utils._typedefs',
    'sklearn.utils._heap',
    'sklearn.utils._sorting',
    'sklearn.utils._vector_sentinel',
    'sklearn.neighbors._partition_nodes',
    'sklearn.tree._utils',
    'numpy',
    'scipy',
    'scipy.sparse',
    'scipy.special',
    'joblib',
    'threadpoolctl',
]

# Ajoute les sous-modules détectés dynamiquement
hiddenimports += sklearn_hidden
hiddenimports += numpy_hidden
hiddenimports += scipy_hidden


# ============================================================================
# EXCLUSIONS (allège le build)
# ============================================================================

excludes = [
    'matplotlib',
    'pandas',
    'pytest',
    'IPython',
    'jupyter',
    'notebook',
]


# ============================================================================
# ANALYSIS
# ============================================================================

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


# ============================================================================
# EXE
# ============================================================================

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Mageni',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='icon.ico' if os.path.exists('icon.ico') else None,
)


# ============================================================================
# COLLECT
# ============================================================================

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='Mageni',
)
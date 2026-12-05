"""
Configuration centrale de Mageni Antivirus.

Résolution robuste des chemins qui fonctionne :
- En développement (python mageni.py)
- En .exe (PyInstaller, exécuté depuis dist/Mageni/)
"""

import os
import sys


# ============================================================================
# VERSION
# ============================================================================

VERSION = "1.0.0"
BUILD_DATE = "2026-01-01"


# ============================================================================
# RÉSOLUTION DU RÉPERTOIRE DE BASE
# ============================================================================

def get_base_dir() -> str:
    """
    Retourne le répertoire de base de l'application.
    
    Fonctionne en dev ET en .exe PyInstaller :
    - En dev : dossier du projet (là où est config.py)
    - En .exe : dossier de l'exécutable (à côté de Mageni.exe)
    
    Returns:
        Chemin absolu du répertoire de base
    """
    # PyInstaller définit sys.frozen = True dans l'exe
    if getattr(sys, 'frozen', False):
        # On est dans un exe : retourne le dossier contenant Mageni.exe
        return os.path.dirname(sys.executable)
    else:
        # En dev : dossier contenant config.py
        return os.path.dirname(os.path.abspath(__file__))


def get_data_dir() -> str:
    """
    Retourne le répertoire 'data' à côté de l'application.
    Le crée si nécessaire.
    """
    base = get_base_dir()
    data_dir = os.path.join(base, "data")
    os.makedirs(data_dir, exist_ok=True)
    return data_dir


# ============================================================================
# CHEMINS PRINCIPAUX
# ============================================================================

BASE_DIR = get_base_dir()
DATA_DIR = get_data_dir()

SIGNATURES_DIR = os.path.join(DATA_DIR, "signatures")
RULES_DIR = os.path.join(DATA_DIR, "rules")
QUARANTINE_DIR = os.path.join(DATA_DIR, "quarantine")
LOGS_DIR = os.path.join(DATA_DIR, "logs")

SIGNATURE_FILE = os.path.join(SIGNATURES_DIR, "malware_signatures.txt")
RULES_FILE = os.path.join(RULES_DIR, "heuristic_rules.json")
DATABASE_FILE = os.path.join(DATA_DIR, "mageni.db")
SCHEDULE_FILE = os.path.join(DATA_DIR, "schedule_config.json")

# Crée tous les dossiers nécessaires au démarrage
for _d in (SIGNATURES_DIR, RULES_DIR, QUARANTINE_DIR, LOGS_DIR):
    os.makedirs(_d, exist_ok=True)


# ============================================================================
# PARAMÈTRES DE SCAN
# ============================================================================

BLOCK_SIZE = 8192
MAX_FILE_SIZE = 500 * 1024 * 1024
CONTENT_SAMPLE_SIZE = 64 * 1024
MAX_FULL_SCAN_SIZE = 100 * 1024 * 1024

SKIP_EXTENSIONS = {
    '.tmp', '.temp', '.log', '.cache', '.bak',
    '.iso', '.vhd', '.vhdx',
}

DANGEROUS_EXTENSIONS = {
    '.exe', '.dll', '.sys', '.bat', '.cmd', '.ps1', '.vbs',
    '.js', '.jar', '.msi', '.scr', '.com', '.pif', '.hta',
    '.cpl', '.msc', '.wsf', '.wsh', '.reg'
}


# ============================================================================
# SÉCURITÉ
# ============================================================================

PROTECTED_DIRECTORIES = [
    r"C:\Windows",
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
    r"C:\Users\All Users",
    r"C:\$Recycle.Bin",
    r"C:\System Volume Information",
    r"C:\Boot",
    r"C:\Recovery"
]


# ============================================================================
# RÉSEAU
# ============================================================================

REQUEST_TIMEOUT = 30
USER_AGENT = "Mageni-Antivirus/1.0"

DEFAULT_SIGNATURE_URL = (
    "https://raw.githubusercontent.com/mageni/signatures/main/signatures.txt"
)
DEFAULT_RULES_URL = (
    "https://raw.githubusercontent.com/mageni/rules/main/heuristic_rules.json"
)


# ============================================================================
# SURVEILLANCE
# ============================================================================

USB_POLL_INTERVAL = 5


# ============================================================================
# LOGGING
# ============================================================================

LOG_LEVEL = "INFO"
LOG_FORMAT = "%(asctime)s - %(levelname)-8s - %(message)s"
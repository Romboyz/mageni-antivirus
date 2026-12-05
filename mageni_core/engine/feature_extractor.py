"""
Extraction de features pour l'IA locale.

Analyse un fichier et retourne un vecteur de features numériques
utilisables par un modèle ML.

Performance : limité à 64 Ko de lecture pour rester rapide.
"""

import os
import math
import re
from typing import List, Optional
from collections import Counter

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

NUM_FEATURES = 12

# Taille max d'analyse (64 Ko) — assez pour détecter, rapide à lire
MAX_SAMPLE_SIZE = 64 * 1024

# Patterns suspects
SUSPICIOUS_PATTERNS = [
    rb'http://', rb'https://', rb'ftp://',
    rb'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
    rb'cmd\.exe', rb'powershell', rb'wscript',
    rb'CreateRemoteThread', rb'VirtualAlloc',
    rb'WriteProcessMemory', rb'LoadLibrary',
    rb'RegSetValue', rb'RegCreateKey',
    rb'CreateFile', rb'CryptEncrypt',
]


# ============================================================================
# FONCTIONS UTILITAIRES
# ============================================================================

def calculate_entropy(data: bytes) -> float:
    """Entropie de Shannon (0-8). > 7 = chiffré/packé."""
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counter.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def extract_pe_info(data: bytes) -> dict:
    """Extrait les infos basiques de l'en-tête PE."""
    info = {"is_pe": False, "num_sections": 0, "has_imports": False}
    
    if len(data) < 64 or data[:2] != b'MZ':
        return info
    
    try:
        pe_offset = int.from_bytes(data[0x3C:0x40], 'little')
        if pe_offset + 24 > len(data):
            return info
        if data[pe_offset:pe_offset + 4] != b'PE\x00\x00':
            return info
        
        info["is_pe"] = True
        num_sections = int.from_bytes(data[pe_offset + 6:pe_offset + 8], 'little')
        info["num_sections"] = min(num_sections, 32)  # Cap à 32
        
        for i in range(min(num_sections, 32)):
            sec_offset = pe_offset + 24 + (40 * i)
            if sec_offset + 8 > len(data):
                break
            sec_name = data[sec_offset:sec_offset + 8].rstrip(b'\x00')
            if b'.idata' in sec_name:
                info["has_imports"] = True
    except Exception:
        pass
    
    return info


def count_suspicious_patterns(data: bytes) -> int:
    """Compte les patterns suspects (limité à 20 pour éviter les extrêmes)."""
    count = 0
    for pattern in SUSPICIOUS_PATTERNS:
        count += len(re.findall(pattern, data, re.IGNORECASE))
        if count > 20:
            return 20
    return count


def calculate_printable_ratio(data: bytes) -> float:
    """Ratio de caractères imprimables (0-1)."""
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data)


# ============================================================================
# EXTRACTEUR
# ============================================================================

class FeatureExtractor:
    """Extrait les features d'un fichier pour l'IA."""
    
    def extract(self, filepath: str) -> Optional[List[float]]:
        """
        Extrait les features d'un fichier.
        
        Lit seulement 64 Ko max pour rester rapide (~1-5ms par fichier).
        
        Returns:
            Vecteur de NUM_FEATURES float, ou None si erreur
        """
        try:
            # Vérifie la taille du fichier d'abord
            try:
                file_size = os.path.getsize(filepath)
            except OSError:
                return None
            
            # Ignore les fichiers vides ou trop gros pour analyse IA
            if file_size == 0 or file_size > 100 * 1024 * 1024:
                return None
            
            # Lit seulement les 64 premiers Ko
            with open(filepath, 'rb') as f:
                data = f.read(MAX_SAMPLE_SIZE)
            
            if not data:
                return [0.0] * NUM_FEATURES
            
            ext = os.path.splitext(filepath)[1].lower()
            basename = os.path.basename(filepath)
            
            # Calcule les features
            entropy = calculate_entropy(data)
            pe_info = extract_pe_info(data)
            suspicious = count_suspicious_patterns(data)
            printable = calculate_printable_ratio(data)
            
            is_exe = 1.0 if ext in ('.exe', '.dll', '.sys', '.scr') else 0.0
            is_script = 1.0 if ext in ('.ps1', '.bat', '.cmd', '.vbs', '.js') else 0.0
            is_archive = 1.0 if ext in ('.zip', '.rar', '.7z', '.tar', '.gz') else 0.0
            
            size_score = min(1.0, math.log10(max(file_size, 1)) / 7.0)
            
            return [
                entropy,
                size_score,
                float(pe_info["is_pe"]),
                float(pe_info["num_sections"]),
                float(pe_info["has_imports"]),
                float(suspicious),
                printable,
                is_exe,
                is_script,
                is_archive,
                min(1.0, len(basename) / 50.0),
                float(basename.count('.')),
            ]
        
        except Exception as e:
            logger.debug(f"Erreur extraction features {filepath} : {e}")
            return None
    
    def extract_batch(self, filepaths: List[str]) -> tuple:
        """Extrait les features pour plusieurs fichiers."""
        X = []
        valid = []
        for fp in filepaths:
            features = self.extract(fp)
            if features is not None:
                X.append(features)
                valid.append(fp)
        return X, valid


# ============================================================================
# TEST
# ============================================================================

def test_feature_extractor():
    """Test de l'extraction."""
    import tempfile, shutil, time
    
    print("\n" + "="*60)
    print("🧪 TEST EXTRACTION FEATURES")
    print("="*60 + "\n")
    
    extractor = FeatureExtractor()
    test_dir = tempfile.mkdtemp(prefix="mageni_features_")
    
    test_files = {
        "text.txt": b"Hello world, this is a normal text file." * 100,
        "random.bin": os.urandom(1024),
        "script.ps1": b"powershell -enc SGVsbG8=" * 50,
        "double.pdf.exe": b"MZ" + b"\x00" * 100,
    }
    
    for name, content in test_files.items():
        path = os.path.join(test_dir, name)
        with open(path, 'wb') as f:
            f.write(content)
        
        start = time.time()
        features = extractor.extract(path)
        elapsed = (time.time() - start) * 1000
        
        print(f"📄 {name} ({elapsed:.1f}ms)")
        if features:
            print(f"   Entropie     : {features[0]:.2f}")
            print(f"   PE           : {features[2]:.0f}")
            print(f"   Suspects     : {features[5]:.0f}")
            print(f"   Imprimables  : {features[6]:.2f}")
            print(f"   Is EXE       : {features[7]:.0f}")
        print()
    
    shutil.rmtree(test_dir, ignore_errors=True)
    print("="*60)
    print("✅ TEST TERMINÉ")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_feature_extractor()
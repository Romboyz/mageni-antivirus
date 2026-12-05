"""
Configuration pytest et fixtures partagées.

conftest.py est automatiquement chargé par pytest.
Les fixtures définies ici sont accessibles dans tous les tests.
"""

import os
import sys
import tempfile
import shutil
import pytest

# Ajoute la racine du projet au PYTHONPATH
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def temp_dir():
    """Crée un dossier temporaire, le nettoie après le test."""
    path = tempfile.mkdtemp(prefix="mageni_test_")
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def sample_text_file(temp_dir):
    """Crée un fichier texte simple."""
    path = os.path.join(temp_dir, "sample.txt")
    with open(path, 'w', encoding='utf-8') as f:
        f.write("Ceci est un fichier de test.\n")
    return path


@pytest.fixture
def eicar_file(temp_dir):
    """
    Crée un fichier EICAR (fichier de test antivirus standard).
    ATTENTION : Windows Defender peut le mettre en quarantaine.
    """
    path = os.path.join(temp_dir, "eicar.com")
    eicar = r'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    with open(path, 'w', encoding='utf-8') as f:
        f.write(eicar)
    return path


@pytest.fixture
def fake_signature_file(temp_dir):
    """Crée un fichier de signatures de test."""
    path = os.path.join(temp_dir, "signatures.txt")
    with open(path, 'w', encoding='utf-8') as f:
        f.write("# Test signatures\n")
        f.write("a" * 64 + "|Test.Malware1|HIGH|Description 1\n")
        f.write("b" * 64 + "|Test.Malware2|LOW|Description 2\n")
        f.write("c" * 64 + "|Test.Malware3|CRITICAL|Description 3\n")
    return path


@pytest.fixture
def fake_rules_file(temp_dir):
    """Crée un fichier de règles heuristiques de test."""
    import json
    path = os.path.join(temp_dir, "rules.json")
    data = {
        "version": "1.0",
        "rules": [
            {
                "id": "T001",
                "name": "Test double extension",
                "severity": "HIGH",
                "enabled": True,
                "conditions": {
                    "type": "filename_pattern",
                    "patterns": ["\\.exe$", "\\.pdf\\.exe$"]
                }
            },
            {
                "id": "T002",
                "name": "Test size",
                "severity": "LOW",
                "enabled": True,
                "conditions": {
                    "type": "size_check",
                    "max_size": 100,
                    "extensions": [".exe"]
                }
            }
        ]
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f)
    return path
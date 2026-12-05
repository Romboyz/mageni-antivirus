"""Tests pour mageni_core/engine/signature_detector.py"""

import os
import pytest
from mageni_core.engine.signature_detector import (
    SignatureDetector,
    ThreatInfo,
)
from mageni_core.utils.hash_utils import calculate_file_hash


class TestThreatInfo:
    """Tests pour la classe ThreatInfo."""
    
    def test_valid_threat(self):
        """Création avec valeurs valides."""
        t = ThreatInfo("a" * 64, "Test.Malware", "HIGH", "Desc")
        assert t.malware_name == "Test.Malware"
        assert t.threat_level == "HIGH"
    
    def test_invalid_level_defaults(self):
        """Niveau invalide -> MEDIUM."""
        t = ThreatInfo("a" * 64, "Test", "INVALID", "Desc")
        assert t.threat_level == "MEDIUM"
    
    def test_to_dict(self):
        """Sérialisation correcte."""
        t = ThreatInfo("a" * 64, "Test", "HIGH", "Desc", "/path")
        d = t.to_dict()
        assert d['name'] == "Test"
        assert d['level'] == "HIGH"
        assert d['filepath'] == "/path"


class TestSignatureDetectorLoading:
    """Tests pour le chargement."""
    
    def test_init_empty(self):
        """Nouveau détecteur non chargé."""
        d = SignatureDetector()
        assert d.is_loaded is False
        assert d.total_signatures == 0
    
    def test_load_valid_file(self, fake_signature_file):
        """Chargement d'un fichier valide."""
        d = SignatureDetector()
        assert d.load_signatures(fake_signature_file) is True
        assert d.total_signatures == 3
        assert d.is_loaded is True
    
    def test_load_missing_file(self):
        """Fichier inexistant -> False."""
        d = SignatureDetector()
        assert d.load_signatures("/chemin/inexistant.txt") is False
        assert d.is_loaded is False
    
    def test_load_invalid_format(self, temp_dir):
        """Fichier avec lignes invalides."""
        path = os.path.join(temp_dir, "invalid.txt")
        with open(path, 'w') as f:
            f.write("not_a_valid_signature\n")
            f.write("a" * 64 + "|Test|HIGH|Desc\n")  # Valide
        d = SignatureDetector()
        d.load_signatures(path)
        assert d.total_signatures == 1


class TestSignatureDetectorCheck:
    """Tests pour la vérification."""
    
    @pytest.fixture
    def detector(self, fake_signature_file):
        """Détecteur chargé avec signatures de test."""
        d = SignatureDetector()
        d.load_signatures(fake_signature_file)
        return d
    
    def test_check_clean_file(self, detector, sample_text_file):
        """Fichier sain -> None."""
        assert detector.check_file(sample_text_file) is None
    
    def test_check_infected_file(self, detector, temp_dir):
        """Fichier avec hash correspondant -> ThreatInfo."""
        # Crée un fichier et ajoute son hash aux signatures
        path = os.path.join(temp_dir, "infected.exe")
        with open(path, 'w') as f:
            f.write("malware content")
        
        # Récupère son hash
        file_hash = calculate_file_hash(path, 'sha256')
        
        # Ajoute manuellement dans le détecteur
        detector._signatures[file_hash] = ThreatInfo(
            file_hash, "Test.Malware", "HIGH", "Test"
        )
        
        threat = detector.check_file(path)
        assert threat is not None
        assert threat.malware_name == "Test.Malware"
    
    def test_check_hash_direct(self, detector):
        """Recherche par hash direct."""
        # Utilise un hash présent dans le fichier fixture
        result = detector.check_hash("a" * 64)
        assert result is not None
        assert result.malware_name == "Test.Malware1"
    
    def test_check_not_loaded(self, sample_text_file):
        """Sans chargement -> None."""
        d = SignatureDetector()
        assert d.check_file(sample_text_file) is None
    
    def test_is_infected(self, detector, temp_dir):
        """Test simplifié d'infection."""
        path = os.path.join(temp_dir, "clean.txt")
        with open(path, 'w') as f:
            f.write("clean")
        assert detector.is_infected(path) is False


class TestStatistics:
    """Tests des statistiques."""
    
    def test_statistics(self, fake_signature_file):
        """Statistiques cohérentes."""
        d = SignatureDetector()
        d.load_signatures(fake_signature_file)
        stats = d.get_statistics()
        assert stats['total_signatures'] == 3
        assert stats['threat_levels']['HIGH'] == 1
        assert stats['threat_levels']['CRITICAL'] == 1
        assert stats['threat_levels']['LOW'] == 1
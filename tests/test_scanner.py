"""Tests d'intégration pour le scanner."""

import os
import pytest
from mageni_core.engine.scanner import Scanner
from mageni_core.engine.threat_analyzer import Verdict


@pytest.fixture
def scanner(fake_signature_file, fake_rules_file, monkeypatch):
    """Scanner initialisé avec données de test."""
    # Redirige les chemins par défaut vers les fixtures
    s = Scanner()
    s.signature_detector.load_signatures(fake_signature_file)
    s.heuristic_detector.load_rules(fake_rules_file)
    s._is_ready = True
    return s


class TestScanner:
    """Tests du scanner."""
    
    def test_scan_clean_file(self, scanner, sample_text_file):
        """Fichier sain -> CLEAN."""
        result = scanner.scan_file(sample_text_file)
        assert result.verdict == Verdict.CLEAN
    
    def test_scan_suspicious_file(self, scanner, temp_dir):
        """Double extension -> SUSPICIOUS/INFECTED."""
        path = os.path.join(temp_dir, "fake.pdf.exe")
        with open(path, 'w') as f:
            f.write("test")
        result = scanner.scan_file(path)
        assert result.verdict in (Verdict.SUSPICIOUS, Verdict.INFECTED)
    
    def test_scan_nonexistent(self, scanner):
        """Fichier inexistant -> CLEAN par défaut."""
        result = scanner.scan_file("/inexistant")
        assert result.verdict == Verdict.CLEAN
    
    def test_scan_directory(self, scanner, temp_dir):
        """Scan d'un dossier."""
        # Crée plusieurs fichiers
        for name in ["clean.txt", "suspicious.pdf.exe", "neutral.dat"]:
            with open(os.path.join(temp_dir, name), 'w') as f:
                f.write("test")
        
        results = list(scanner.scan_directory(temp_dir))
        # Seuls les non-clean sont yield
        assert len(results) >= 1
    
    def test_scan_stats(self, scanner, temp_dir):
        """Stats du dernier scan."""
        with open(os.path.join(temp_dir, "a.txt"), 'w') as f:
            f.write("a")
        
        list(scanner.scan_directory(temp_dir))
        stats = scanner.get_last_scan_stats()
        assert stats['files_scanned'] >= 1
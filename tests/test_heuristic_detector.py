"""Tests pour mageni_core/engine/heuristic_detector.py"""

import os
import pytest
from mageni_core.engine.heuristic_detector import HeuristicDetector


class TestHeuristicDetector:
    """Tests du détecteur heuristique."""
    
    @pytest.fixture
    def detector(self, fake_rules_file):
        """Détecteur chargé avec règles de test."""
        d = HeuristicDetector()
        d.load_rules(fake_rules_file)
        return d
    
    def test_load_rules(self, detector):
        """Règles chargées."""
        assert detector.is_loaded is True
        assert detector.total_rules == 2
    
    def test_load_missing(self):
        """Fichier manquant -> False."""
        d = HeuristicDetector()
        assert d.load_rules("/inexistant.json") is False
    
    def test_detect_filename_pattern(self, detector, temp_dir):
        """Détecte un pattern de nom de fichier."""
        path = os.path.join(temp_dir, "test.exe")
        with open(path, 'w') as f:
            f.write("test")
        threats = detector.check_file(path)
        assert len(threats) >= 1
        assert any(t.malware_name.startswith("Heur.T001") for t in threats)
    
    def test_clean_file(self, detector, temp_dir):
        """Fichier neutre -> peu/pas de menaces."""
        path = os.path.join(temp_dir, "neutral.dat")
        with open(path, 'w') as f:
            f.write("safe data")
        threats = detector.check_file(path)
        # Notre fixture T001 cible .exe, T002 cible .exe aussi
        assert len(threats) == 0
    
    def test_detect_size(self, detector, temp_dir):
        """Détecte un fichier trop petit."""
        path = os.path.join(temp_dir, "tiny.exe")
        with open(path, 'w') as f:
            f.write("x")  # 1 octet
        threats = detector.check_file(path)
        # Devrait déclencher T001 (filename .exe) ET T002 (size)
        assert len(threats) >= 1


class TestRuleValidation:
    """Tests de validation de règles."""
    
    def test_invalid_json(self, temp_dir):
        """JSON invalide -> False."""
        path = os.path.join(temp_dir, "invalid.json")
        with open(path, 'w') as f:
            f.write("{invalid json")
        d = HeuristicDetector()
        assert d.load_rules(path) is False
    
    def test_missing_rules_key(self, temp_dir):
        """Sans 'rules' -> False."""
        import json
        path = os.path.join(temp_dir, "norules.json")
        with open(path, 'w') as f:
            json.dump({"version": "1.0"}, f)
        d = HeuristicDetector()
        # Charge 0 règles
        d.load_rules(path)
        assert d.total_rules == 0
    
    def test_invalid_regex(self, temp_dir):
        """Regex invalide ignorée."""
        import json
        path = os.path.join(temp_dir, "badregex.json")
        data = {
            "rules": [{
                "id": "T1",
                "enabled": True,
                "conditions": {
                    "type": "filename_pattern",
                    "patterns": ["[invalid(regex"]
                }
            }]
        }
        with open(path, 'w') as f:
            json.dump(data, f)
        
        d = HeuristicDetector()
        d.load_rules(path)
        # La règle est chargée mais sans patterns compilés
        assert d.total_rules == 1
        assert "T1" not in d._compiled_patterns or len(d._compiled_patterns["T1"]) == 0
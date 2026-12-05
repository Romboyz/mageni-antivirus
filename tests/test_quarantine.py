"""Tests pour mageni_core/protection/quarantine.py"""

import os
import pytest
from mageni_core.protection.quarantine import QuarantineManager


class FakeThreat:
    """Fausse menace pour les tests."""
    def __init__(self):
        self.malware_name = "Test.Malware"
        self.threat_level = "HIGH"
        self.description = "Menace de test"


@pytest.fixture
def qm(temp_dir):
    """Gestionnaire de quarantaine sur dossier temporaire."""
    return QuarantineManager(quarantine_dir=os.path.join(temp_dir, "quarantine"))


@pytest.fixture
def infected_file(temp_dir):
    """Crée un fichier infecté simulé."""
    path = os.path.join(temp_dir, "infected.txt")
    with open(path, 'w', encoding='utf-8') as f:
        f.write("Je suis infecté !")
    return path


class TestQuarantineManager:
    """Tests du gestionnaire de quarantaine."""
    
    def test_init_creates_dir(self, qm):
        """Le dossier est créé."""
        assert os.path.exists(qm.quarantine_dir)
    
    def test_quarantine_file(self, qm, infected_file):
        """Mise en quarantaine basique."""
        qid = qm.quarantine_file(infected_file, FakeThreat())
        assert qid is not None
        # Original supprimé
        assert not os.path.exists(infected_file)
        # Fichier chiffré créé
        items = qm.list_quarantined()
        assert len(items) == 1
        assert items[0]['threat_name'] == "Test.Malware"
    
    def test_quarantine_nonexistent(self, qm):
        """Fichier inexistant -> None."""
        qid = qm.quarantine_file("/inexistant.txt", FakeThreat())
        assert qid is None
    
    def test_restore(self, qm, infected_file):
        """Restauration fonctionne."""
        # Sauvegarde le contenu original
        with open(infected_file, 'r') as f:
            original_content = f.read()
        
        qid = qm.quarantine_file(infected_file, FakeThreat())
        restore_path = infected_file + ".restored"
        
        assert qm.restore_file(qid, restore_path) is True
        assert os.path.exists(restore_path)
        
        # Contenu identique (chiffrement XOR réversible)
        with open(restore_path, 'r') as f:
            restored_content = f.read()
        assert restored_content == original_content
    
    def test_delete_permanently(self, qm, infected_file):
        """Suppression définitive."""
        qid = qm.quarantine_file(infected_file, FakeThreat())
        assert qm.delete_permanently(qid) is True
        assert len(qm.list_quarantined()) == 0
    
    def test_get_nonexistent(self, qm):
        """ID inexistant -> None."""
        assert qm.get_item("fake-id") is None
    
    def test_statistics(self, qm, temp_dir):
        """Statistiques cohérentes."""
        for i in range(3):
            path = os.path.join(temp_dir, f"file{i}.txt")
            with open(path, 'w') as f:
                f.write(f"content{i}")
            qm.quarantine_file(path, FakeThreat())
        
        stats = qm.get_statistics()
        assert stats['total'] == 3
        assert stats['active'] == 3
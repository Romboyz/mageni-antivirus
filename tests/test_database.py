"""Tests pour la base de données."""

import os
import pytest
from mageni_core.management.database import Database


@pytest.fixture
def db(temp_dir):
    """Base de données sur fichier temporaire."""
    return Database(db_path=os.path.join(temp_dir, "test.db"))


class TestDatabaseScans:
    """Tests des scans."""
    
    def test_start_scan(self, db):
        """Création d'un scan."""
        sid = db.start_scan("QUICK", "/test")
        assert sid is not None
        assert sid > 0
    
    def test_finish_scan(self, db):
        """Fin de scan."""
        sid = db.start_scan("QUICK")
        assert db.finish_scan(sid, 100, 5) is True
        scan = db.get_scan(sid)
        assert scan['status'] == "COMPLETED"
        assert scan['files_scanned'] == 100
        assert scan['threats_found'] == 5
    
    def test_recent_scans(self, db):
        """Récupération des scans récents."""
        for i in range(3):
            sid = db.start_scan("QUICK", f"/test{i}")
            db.finish_scan(sid, 10, 0)
        scans = db.get_recent_scans(limit=2)
        assert len(scans) == 2


class TestDatabaseThreats:
    """Tests des menaces."""
    
    def test_add_threat(self, db):
        """Ajout d'une menace."""
        sid = db.start_scan("QUICK")
        tid = db.add_threat(sid, "/file.exe", "Test.Malware", "HIGH")
        assert tid is not None
    
    def test_get_threats(self, db):
        """Récupération des menaces."""
        sid = db.start_scan("QUICK")
        db.add_threat(sid, "/a.exe", "M1", "HIGH")
        db.add_threat(sid, "/b.exe", "M2", "LOW")
        
        threats = db.get_threats(scan_id=sid)
        assert len(threats) == 2
    
    def test_threats_by_level(self, db):
        """Filtre par niveau."""
        sid = db.start_scan("QUICK")
        db.add_threat(sid, "/a.exe", "M1", "HIGH")
        db.add_threat(sid, "/b.exe", "M2", "LOW")
        
        high = db.get_threats_by_level("HIGH")
        assert len(high) == 1


class TestDatabaseSettings:
    """Tests des settings."""
    
    def test_set_get(self, db):
        """Définir et récupérer."""
        db.set_setting("theme", "dark")
        assert db.get_setting("theme") == "dark"
    
    def test_get_default(self, db):
        """Valeur par défaut."""
        assert db.get_setting("missing", "default") == "default"
    
    def test_update(self, db):
        """Mise à jour."""
        db.set_setting("k", "v1")
        db.set_setting("k", "v2")
        assert db.get_setting("k") == "v2"


class TestDatabaseStats:
    """Tests des statistiques."""
    
    def test_empty_stats(self, db):
        """Stats sur base vide."""
        stats = db.get_statistics()
        assert stats['total_scans'] == 0
        assert stats['total_threats'] == 0
    
    def test_stats_after_data(self, db):
        """Stats cohérentes."""
        sid = db.start_scan("QUICK")
        db.add_threat(sid, "/a.exe", "M1", "HIGH")
        db.add_threat(sid, "/b.exe", "M2", "LOW")
        
        stats = db.get_statistics()
        assert stats['total_scans'] == 1
        assert stats['total_threats'] == 2
        assert stats['threats_by_level']['HIGH'] == 1
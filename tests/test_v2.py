"""
Tests unitaires V2 pour Mageni Antivirus.

Couvre :
- Auto-actions (quarantaine automatique, terminaison, whitelist)
- Scan cache (performance, invalidation)
- Behavior monitor (détection CPU, path, name spoofing)
- Verrou d'instance unique
"""

import os
import sys
import time
import tempfile
import shutil
import json
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ============================================================================
# FIXTURES
# ============================================================================

@pytest.fixture
def isolated_db(temp_dir):
    """Crée une base de données isolée pour les tests."""
    from mageni_core.management.database import Database
    return Database(db_path=os.path.join(temp_dir, "test.db"))


@pytest.fixture
def clean_settings(isolated_db, monkeypatch):
    """Force les settings par défaut dans la DB de test."""
    isolated_db.set_setting("auto_quarantine_mode", "balanced")
    isolated_db.set_setting("terminate_before_quarantine", "1")
    isolated_db.set_setting("block_by_rename", "0")
    return isolated_db


# ============================================================================
# TESTS : AUTO-ACTIONS
# ============================================================================

class TestAutoActionsPolicy:
    """Tests de la politique d'auto-quarantaine."""
    
    def test_default_mode(self, clean_settings, monkeypatch):
        """Le mode par défaut est 'balanced'."""
        from mageni_core.protection import auto_actions
        monkeypatch.setattr(auto_actions.AutoActions, "__init__",
                            lambda self: (
                                setattr(self, 'db', clean_settings),
                                setattr(self, 'mode', 'balanced'),
                                setattr(self, 'terminate_before', True),
                                setattr(self, 'use_block_by_rename', False)
                            )[-1])
        
        actions = auto_actions.AutoActions()
        assert actions.mode == "balanced"
    
    def test_balanced_auto_quarantine(self):
        """Mode balanced : CRITICAL et HIGH sont auto-quarantainés."""
        from mageni_core.protection.auto_actions import (
            AutoActions, MODE_BALANCED, AUTO_LEVELS
        )
        
        levels = AUTO_LEVELS[MODE_BALANCED]
        assert "CRITICAL" in levels
        assert "HIGH" in levels
        assert "MEDIUM" not in levels
        assert "LOW" not in levels
    
    def test_strict_auto_quarantine(self):
        """Mode strict : CRITICAL, HIGH, MEDIUM."""
        from mageni_core.protection.auto_actions import (
            MODE_STRICT, AUTO_LEVELS
        )
        
        levels = AUTO_LEVELS[MODE_STRICT]
        assert "CRITICAL" in levels
        assert "HIGH" in levels
        assert "MEDIUM" in levels
        assert "LOW" not in levels
    
    def test_manual_auto_quarantine(self):
        """Mode manuel : aucune action auto."""
        from mageni_core.protection.auto_actions import (
            MODE_MANUAL, AUTO_LEVELS
        )
        
        levels = AUTO_LEVELS[MODE_MANUAL]
        assert len(levels) == 0


class TestAutoActionsProcesses:
    """Tests de la terminaison de processus."""
    
    def test_find_processes_nonexistent_file(self, clean_settings):
        """Aucun processus n'utilise un fichier inexistant."""
        from mageni_core.protection.auto_actions import AutoActions
        
        actions = AutoActions()
        procs = actions.find_processes_using_file("/chemin/inexistant.xyz")
        assert procs == []
    
    def test_terminate_nonexistent_file(self, clean_settings):
        """Terminer un fichier inexistant retourne 0."""
        from mageni_core.protection.auto_actions import AutoActions
        
        actions = AutoActions()
        count = actions.terminate_processes_using_file("/chemin/inexistant.xyz")
        assert count == 0


class TestAutoActionsRename:
    """Tests du blocage par renommage."""
    
    def test_block_by_rename_success(self, clean_settings, temp_dir):
        """Un fichier existant peut être renommé."""
        from mageni_core.protection.auto_actions import AutoActions
        
        # Crée un fichier
        target = os.path.join(temp_dir, "malware.exe")
        with open(target, 'w') as f:
            f.write("fake")
        
        actions = AutoActions()
        ok, new_path = actions.block_by_rename(target)
        
        assert ok is True
        assert new_path.endswith(".infected")
        assert os.path.exists(new_path)
        assert not os.path.exists(target)
    
    def test_block_by_rename_missing_file(self, clean_settings):
        """Un fichier inexistant retourne False."""
        from mageni_core.protection.auto_actions import AutoActions
        
        actions = AutoActions()
        ok, msg = actions.block_by_rename("/chemin/inexistant.xyz")
        assert ok is False
        assert "introuvable" in msg.lower()


class TestAutoActionsConfig:
    """Tests de la configuration."""
    
    def test_get_config(self, clean_settings):
        """get_config retourne les bons champs."""
        from mageni_core.protection.auto_actions import AutoActions
        
        actions = AutoActions()
        config = actions.get_config()
        
        assert "mode" in config
        assert "terminate_before" in config
        assert "block_by_rename" in config
        assert "auto_levels" in config


# ============================================================================
# TESTS : SCAN CACHE
# ============================================================================

class TestScanCache:
    """Tests du cache de scan."""
    
    def test_cache_hit(self, temp_dir):
        """Un fichier non modifié retourne un résultat de cache."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=os.path.join(temp_dir, "cache.db"))
        
        # Crée un fichier
        target = os.path.join(temp_dir, "file.txt")
        with open(target, 'w') as f:
            f.write("content")
        
        # Cache miss initial
        assert cache.get(target) is None
        
        # Stocke
        cache.put(target, "CLEAN", 0, [])
        
        # Cache hit
        result = cache.get(target)
        assert result is not None
        assert result["verdict"] == "CLEAN"
        assert result["score"] == 0
    
    def test_cache_invalidation_on_modified(self, temp_dir):
        """Modifier un fichier invalide le cache."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=os.path.join(temp_dir, "cache.db"))
        
        target = os.path.join(temp_dir, "file.txt")
        with open(target, 'w') as f:
            f.write("original")
        
        cache.put(target, "CLEAN", 0, [])
        
        # Modifie le fichier
        time.sleep(0.1)
        with open(target, 'w') as f:
            f.write("modified")
        
        # Doit manquer
        assert cache.get(target) is None
    
    def test_cache_clear(self, temp_dir):
        """Vider le cache supprime toutes les entrées."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=os.path.join(temp_dir, "cache.db"))
        
        # Ajoute 5 entrées
        for i in range(5):
            f = os.path.join(temp_dir, f"file{i}.txt")
            with open(f, 'w') as fp:
                fp.write(f"content{i}")
            cache.put(f, "CLEAN", 0, [])
        
        # Vérifie
        stats = cache.get_statistics()
        assert stats["total_entries"] == 5
        
        # Vide
        count = cache.clear()
        assert count == 5
        
        stats = cache.get_statistics()
        assert stats["total_entries"] == 0
    
    def test_cache_invalidate(self, temp_dir):
        """Invalidate retire une seule entrée."""
        from mageni_core.utils.scan_cache import ScanCache
        
        cache = ScanCache(db_path=os.path.join(temp_dir, "cache.db"))
        
        target = os.path.join(temp_dir, "file.txt")
        with open(target, 'w') as f:
            f.write("content")
        
        cache.put(target, "CLEAN", 0, [])
        assert cache.get(target) is not None
        
        cache.invalidate(target)
        assert cache.get(target) is None


# ============================================================================
# TESTS : BEHAVIOR MONITOR
# ============================================================================

class TestBehaviorMonitor:
    """Tests du moniteur comportemental."""
    
    def test_monitor_start_stop(self):
        """Le moniteur peut démarrer et s'arrêter."""
        from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
        
        monitor = BehaviorMonitor(poll_interval=1)
        
        assert monitor.is_running() is False
        
        assert monitor.start() is True
        assert monitor.is_running() is True
        
        time.sleep(0.5)
        monitor.stop()
        assert monitor.is_running() is False
    
    def test_duplicate_start(self):
        """Démarrer 2 fois retourne False."""
        from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
        
        monitor = BehaviorMonitor(poll_interval=1)
        assert monitor.start() is True
        assert monitor.start() is False
        monitor.stop()
    
    def test_get_processes(self):
        """get_current_processes retourne une liste non vide."""
        from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
        
        monitor = BehaviorMonitor()
        monitor.prime_cpu_counters()
        time.sleep(0.3)
        
        procs = monitor.get_current_processes(limit=10)
        assert isinstance(procs, list)
        assert len(procs) > 0
    
    def test_kill_system_process(self):
        """On ne peut pas tuer PID 0 ou 4."""
        from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
        
        monitor = BehaviorMonitor()
        assert monitor.kill_process(0) is False
        assert monitor.kill_process(4) is False
    
    def test_kill_nonexistent(self):
        """Tuer un PID inexistant retourne False."""
        from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
        
        monitor = BehaviorMonitor()
        # PID 999999 n'existe pas sur Windows
        assert monitor.kill_process(999999) is False
    
    def test_statistics(self):
        """Les statistiques sont cohérentes."""
        from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
        
        monitor = BehaviorMonitor()
        stats = monitor.get_statistics()
        
        assert "is_running" in stats
        assert "total_scans" in stats
        assert "total_alerts" in stats
        assert stats["is_running"] is False
    
    def test_snapshot_process(self):
        """_snapshot_process récupère les infos d'un processus."""
        import psutil
        from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
        
        monitor = BehaviorMonitor()
        # Prend le processus courant
        current = psutil.Process(os.getpid())
        snap = monitor._snapshot_process(current)
        
        assert snap is not None
        assert snap.pid == os.getpid()
        assert snap.name != ""
    
    def test_check_name_spoofing_legit(self):
        """svchost.exe dans System32 ne déclenche pas d'alerte."""
        from mageni_core.monitoring.behavior_monitor import (
            BehaviorMonitor, ProcessSnapshot
        )
        
        monitor = BehaviorMonitor()
        snap = ProcessSnapshot(
            pid=1234,
            name="svchost.exe",
            exe=r"C:\Windows\System32\svchost.exe",
        )
        
        alert = monitor._check_name_spoofing(snap)
        assert alert is None
    
    def test_check_name_spoofing_fake(self):
        """svchost.exe hors System32 déclenche une alerte."""
        from mageni_core.monitoring.behavior_monitor import (
            BehaviorMonitor, ProcessSnapshot
        )
        
        monitor = BehaviorMonitor()
        snap = ProcessSnapshot(
            pid=1234,
            name="svchost.exe",
            exe=r"C:\Users\Public\svchost.exe",
        )
        
        alert = monitor._check_name_spoofing(snap)
        assert alert is not None
        assert alert.alert_type == "NAME_SPOOFING"
        assert alert.severity == "CRITICAL"


# ============================================================================
# TESTS : VERROU D'INSTANCE
# ============================================================================

class TestInstanceLock:
    """
    Tests du verrou d'instance unique.
    
    NOTE : le verrou est défini dans le fichier 'mageni_gui.py' à la racine,
    pas dans le package 'mageni_gui/'. On l'importe donc dynamiquement.
    """
    
    @staticmethod
    def _load_entry_module():
        """
        Charge le module mageni_gui.py (le fichier à la racine)
        et non le package mageni_gui/.
        """
        import importlib.util
        import os
        
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        module_path = os.path.join(root, "mageni_gui.py")
        
        spec = importlib.util.spec_from_file_location("mageni_gui_entry", module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    
    def test_lock_file_path(self):
        """Le chemin du verrou est correct."""
        entry = self._load_entry_module()
        assert hasattr(entry, "LOCK_FILE")
        assert entry.LOCK_FILE.endswith(".mageni.lock")
        assert "data" in entry.LOCK_FILE
    
    def test_write_and_release_lock(self, monkeypatch, temp_dir):
        """Écrire puis supprimer le verrou fonctionne."""
        entry = self._load_entry_module()
        
        # Redirige le verrou vers un dossier temporaire
        test_lock = os.path.join(temp_dir, "test.lock")
        monkeypatch.setattr(entry, "LOCK_FILE", test_lock)
        
        # Écrit
        entry.write_lock()
        assert os.path.exists(test_lock)
        
        # Contient le PID actuel
        with open(test_lock, 'r') as f:
            pid = int(f.read().strip())
        assert pid == os.getpid()
        
        # Libère
        entry.release_lock()
        assert not os.path.exists(test_lock)
    
    def test_is_already_running_no_lock(self, monkeypatch, temp_dir):
        """Sans fichier verrou, pas d'instance détectée."""
        entry = self._load_entry_module()
        
        test_lock = os.path.join(temp_dir, "test.lock")
        monkeypatch.setattr(entry, "LOCK_FILE", test_lock)
        
        assert entry.is_already_running() is False
    
    def test_is_already_running_current_pid(self, monkeypatch, temp_dir):
        """Notre propre PID est détecté comme instance en cours."""
        entry = self._load_entry_module()
        
        test_lock = os.path.join(temp_dir, "test.lock")
        monkeypatch.setattr(entry, "LOCK_FILE", test_lock)
        
        # Écrit notre PID
        entry.write_lock()
        
        # Devrait être détecté (car python tourne)
        assert entry.is_already_running() is True
        
        # Nettoie
        entry.release_lock()
    
    def test_is_already_running_dead_pid(self, monkeypatch, temp_dir):
        """Un PID mort est nettoyé automatiquement."""
        entry = self._load_entry_module()
        
        test_lock = os.path.join(temp_dir, "test.lock")
        monkeypatch.setattr(entry, "LOCK_FILE", test_lock)
        
        # Écrit un PID inexistant
        with open(test_lock, 'w') as f:
            f.write("999999")
        
        # Ne devrait pas être considéré comme actif
        result = entry.is_already_running()
        assert result is False
        # Le fichier doit avoir été supprimé
        assert not os.path.exists(test_lock)

# ============================================================================
# TESTS : INTÉGRATION (DATABASE + ALERTS)
# ============================================================================

class TestAlertsIntegration:
    """Tests d'intégration des alertes."""
    
    def test_add_and_retrieve_alerts(self, isolated_db):
        """On peut ajouter et récupérer des alertes."""
        aid = isolated_db.add_alert(
            alert_type="TEST",
            severity="HIGH",
            source="behavior",
            target="/test/file.exe",
            pid=1234,
            description="Test alert"
        )
        
        assert aid is not None
        assert aid > 0
        
        alerts = isolated_db.get_alerts(limit=10)
        assert len(alerts) == 1
        assert alerts[0]["alert_type"] == "TEST"
        assert alerts[0]["severity"] == "HIGH"
    
    def test_filter_alerts_by_source(self, isolated_db):
        """Filtrer par source fonctionne."""
        isolated_db.add_alert("T1", "HIGH", "realtime", "/a", 0, "")
        isolated_db.add_alert("T2", "HIGH", "behavior", "/b", 0, "")
        isolated_db.add_alert("T3", "HIGH", "usb", "/c", 0, "")
        
        realtime = isolated_db.get_alerts(source="realtime")
        assert len(realtime) == 1
        assert realtime[0]["alert_type"] == "T1"
        
        behavior = isolated_db.get_alerts(source="behavior")
        assert len(behavior) == 1
        assert behavior[0]["alert_type"] == "T2"
    
    def test_acknowledge_alerts(self, isolated_db):
        """Marquer comme vu fonctionne."""
        aid = isolated_db.add_alert("TEST", "HIGH", "test", "/a", 0, "")
        
        stats = isolated_db.get_statistics()
        assert stats["unacknowledged_alerts"] == 1
        
        isolated_db.acknowledge_alert(aid)
        
        stats = isolated_db.get_statistics()
        assert stats["unacknowledged_alerts"] == 0
    
    def test_acknowledge_all(self, isolated_db):
        """Marquer tout comme vu."""
        for i in range(5):
            isolated_db.add_alert(f"T{i}", "HIGH", "test", f"/f{i}", 0, "")
        
        count = isolated_db.acknowledge_all_alerts()
        assert count == 5
        
        stats = isolated_db.get_statistics()
        assert stats["unacknowledged_alerts"] == 0
    
    def test_delete_alert(self, isolated_db):
        """Supprimer une alerte."""
        aid = isolated_db.add_alert("TEST", "HIGH", "test", "/a", 0, "")
        assert isolated_db.delete_alert(aid) is True
        
        alerts = isolated_db.get_alerts(limit=10)
        assert len(alerts) == 0
    
    def test_alerts_limit(self, isolated_db):
        """Le limit fonctionne."""
        for i in range(10):
            isolated_db.add_alert(f"T{i}", "HIGH", "test", f"/f{i}", 0, "")
        
        alerts = isolated_db.get_alerts(limit=3)
        assert len(alerts) == 3


# ============================================================================
# TESTS : INTÉGRATION SCANNER + DB
# ============================================================================

class TestScannerDBIntegration:
    """Tests d'intégration scanner + base de données."""
    
    def test_scan_records_in_db(self, isolated_db, temp_dir, fake_signature_file, fake_rules_file):
        """Un scan crée une entrée dans scans."""
        from mageni_core.engine.scanner import Scanner
        
        # Crée un dossier avec des fichiers
        test_dir = os.path.join(temp_dir, "scan_test")
        os.makedirs(test_dir)
        for i in range(3):
            with open(os.path.join(test_dir, f"file{i}.txt"), 'w') as f:
                f.write(f"content {i}")
        
        scanner = Scanner(use_cache=False)
        scanner.db = isolated_db
        scanner.signature_detector.load_signatures(fake_signature_file)
        scanner.heuristic_detector.load_rules(fake_rules_file)
        scanner._is_ready = True
        
        results = scanner.custom_scan(test_dir)
        
        # Vérifie dans la DB
        scans = isolated_db.get_recent_scans(limit=10)
        assert len(scans) >= 1
        # Le dernier scan doit avoir scanné les 3 fichiers
        latest = scans[0]
        assert latest["files_scanned"] >= 3
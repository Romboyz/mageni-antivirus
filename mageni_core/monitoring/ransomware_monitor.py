"""
Module de détection comportementale des ransomwares.

Détecte en temps réel :
- Rafales de modifications de fichiers (chiffrement massif)
- Suppression de sauvegardes (vssadmin, wmic)
- Désactivation de services de récupération

Notions utilisées :
- watchdog (surveillance fichiers)
- psutil (processus)
- Threading (surveillance en arrière-plan)
- Fenêtre glissante (détection de rafale)
"""

import os
import time
import threading
from collections import deque
from datetime import datetime
from typing import Dict, List, Optional, Callable, Set

import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileModifiedEvent

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Nombre de fichiers modifiés pour déclencher une alerte
FILES_THRESHOLD = 50

# Fenêtre de temps (secondes) pour la détection de rafale
TIME_WINDOW = 10

# Extensions typiquement ciblées par les ransomwares
SURVEILLED_EXTENSIONS = {
    # Documents
    '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf',
    '.odt', '.ods', '.odp', '.rtf', '.txt',
    # Images
    '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.raw',
    # Vidéos
    '.mp4', '.avi', '.mkv', '.mov', '.wmv',
    # Audio
    '.mp3', '.wav', '.flac', '.aac',
    # Archives
    '.zip', '.rar', '.7z', '.tar', '.gz',
    # Bases de données
    '.db', '.sqlite', '.mdb', '.accdb',
    # Code
    '.py', '.js', '.java', '.cpp', '.cs', '.php',
}

# Commandes suspectes (suppression de sauvegardes)
SUSPICIOUS_COMMANDS = [
    'vssadmin delete shadows',
    'vssadmin resize shadowstorage',
    'wmic shadowcopy delete',
    'bcdedit /set {default} recoveryenabled no',
    'bcdedit /set {default} bootstatuspolicy ignoreallfailures',
    'wbadmin delete catalog',
    'wbadmin delete systemstatebackup',
]


# ============================================================================
# HANDLER WATCHDOG
# ============================================================================

class RansomwareEventHandler(FileSystemEventHandler):
    """Handler qui notifie le moniteur à chaque modification."""

    def __init__(self, monitor: 'RansomwareMonitor'):
        super().__init__()
        self.monitor = monitor

    def on_modified(self, event):
        if event.is_directory:
            return
        self.monitor._on_file_modified(event.src_path)

    def on_created(self, event):
        if event.is_directory:
            return
        self.monitor._on_file_modified(event.src_path)


# ============================================================================
# MONITEUR RANSOMWARE
# ============================================================================

class RansomwareMonitor:
    """
    Détecte les comportements de ransomware en temps réel.

    Mécanismes :
    1. Fenêtre glissante des modifications de fichiers
    2. Détection des commandes de suppression de sauvegardes
    3. Alerte via callback
    """

    def __init__(self,
                 on_alert: Optional[Callable[[str, str], None]] = None,
                 files_threshold: int = FILES_THRESHOLD,
                 time_window: int = TIME_WINDOW):
        """
        Initialise le moniteur.

        Args:
            on_alert: Callback(alert_type, description) appelé en cas d'alerte
            files_threshold: Nombre de fichiers modifiés pour alerter
            time_window: Fenêtre de temps en secondes
        """
        self.on_alert = on_alert
        self.files_threshold = files_threshold
        self.time_window = time_window

        # État
        self._running = False
        self._observers: List[Observer] = []
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        # Fenêtre glissante : deque de (timestamp, filepath)
        self._recent_modifications: deque = deque()
        self._lock = threading.Lock()

        # Anti-spam : évite de ré-alerter trop souvent
        self._last_alert_time = 0.0
        self._alert_cooldown = 30.0  # secondes

        # Statistiques
        self._total_alerts = 0
        self._total_files_tracked = 0

    # ========================================================================
    # SURVEILLANCE FICHIERS
    # ========================================================================

    def _should_track(self, filepath: str) -> bool:
        """Vérifie si un fichier doit être suivi."""
        ext = os.path.splitext(filepath)[1].lower()
        return ext in SURVEILLED_EXTENSIONS

    def _on_file_modified(self, filepath: str):
        """Appelé à chaque modification de fichier."""
        if not self._should_track(filepath):
            return

        now = time.time()

        with self._lock:
            # Ajoute à la fenêtre glissante
            self._recent_modifications.append((now, filepath))
            self._total_files_tracked += 1

            # Nettoie les vieilles entrées (hors fenêtre)
            while (self._recent_modifications
                   and now - self._recent_modifications[0][0] > self.time_window):
                self._recent_modifications.popleft()

            # Vérifie le seuil
            count = len(self._recent_modifications)

        if count >= self.files_threshold:
            self._trigger_alert(
                "RANSOMWARE_SUSPECTED",
                f"{count} fichiers modifiés en {self.time_window}s "
                f"(seuil: {self.files_threshold})"
            )

    # ========================================================================
    # DÉTECTION COMMANDES SUSPECTES
    # ========================================================================

    def _check_suspicious_processes(self):
        """Scanne les processus pour détecter des commandes suspectes."""
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                try:
                    cmdline = proc.info.get('cmdline') or []
                    if not cmdline:
                        continue

                    # Reconstruit la ligne de commande
                    full_cmd = ' '.join(cmdline).lower()

                    for suspicious in SUSPICIOUS_COMMANDS:
                        if suspicious in full_cmd:
                            self._trigger_alert(
                                "BACKUP_DELETION",
                                f"Commande suspecte détectée : {suspicious}\n"
                                f"Processus : {proc.info['name']} (PID {proc.info['pid']})"
                            )
                            break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            logger.debug(f"Erreur scan processus : {e}")

    # ========================================================================
    # ALERTE
    # ========================================================================

    def _trigger_alert(self, alert_type: str, description: str):
        """Déclenche une alerte (avec anti-spam)."""
        now = time.time()

        # Anti-spam : pas plus d'une alerte toutes les 30s
        if now - self._last_alert_time < self._alert_cooldown:
            return

        self._last_alert_time = now
        self._total_alerts += 1

        logger.critical(f"🚨 RANSOMWARE : {alert_type} - {description}")

        if self.on_alert:
            try:
                self.on_alert(alert_type, description)
            except Exception as e:
                logger.error(f"Erreur callback alerte : {e}")

    # ========================================================================
    # BOUCLE DE SURVEILLANCE
    # ========================================================================

    def _run_process_check_loop(self):
        """Boucle de vérification des processus (toutes les 5s)."""
        logger.info("🔄 Surveillance ransomware démarrée")

        while not self._stop_event.is_set():
            try:
                self._check_suspicious_processes()
            except Exception as e:
                logger.debug(f"Erreur boucle ransomware : {e}")

            self._stop_event.wait(timeout=5)

        logger.info("⏹️ Surveillance ransomware arrêtée")

    # ========================================================================
    # API PUBLIQUE
    # ========================================================================

    def start(self, paths: Optional[List[str]] = None) -> bool:
        """
        Démarre la surveillance.

        Args:
            paths: Dossiers à surveiller (défaut: Documents, Downloads, Desktop)

        Returns:
            True si succès
        """
        if self._running:
            logger.warning("⚠️ Surveillance ransomware déjà active")
            return False

        paths = paths or [
            os.path.expandvars(r"%USERPROFILE%\Documents"),
            os.path.expandvars(r"%USERPROFILE%\Downloads"),
            os.path.expandvars(r"%USERPROFILE%\Desktop"),
        ]

        valid_paths = [p for p in paths if os.path.exists(p)]
        if not valid_paths:
            logger.error("❌ Aucun dossier valide à surveiller")
            return False

        logger.info(f"🛡️ Démarrage surveillance ransomware")
        logger.info(f"   Dossiers : {len(valid_paths)}")
        logger.info(f"   Seuil : {self.files_threshold} fichiers / {self.time_window}s")

        # Crée un observer par dossier
        for path in valid_paths:
            try:
                handler = RansomwareEventHandler(self)
                observer = Observer()
                observer.schedule(handler, path, recursive=True)
                observer.start()
                self._observers.append(observer)
                logger.info(f"   ✅ Surveillance : {path}")
            except Exception as e:
                logger.error(f"   ❌ Impossible de surveiller {path} : {e}")

        if not self._observers:
            return False

        # Lance la boucle de vérification des processus
        self._running = True
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_process_check_loop,
            daemon=True,
            name="MageniRansomwareMonitor"
        )
        self._thread.start()

        return True

    def stop(self):
        """Arrête la surveillance."""
        if not self._running:
            return

        logger.info("⏹️ Arrêt surveillance ransomware...")
        self._stop_event.set()
        self._running = False

        for observer in self._observers:
            try:
                observer.stop()
            except Exception:
                pass

        for observer in self._observers:
            try:
                observer.join(timeout=5)
            except Exception:
                pass

        self._observers.clear()

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        logger.info("✅ Surveillance ransomware arrêtée")

    def is_running(self) -> bool:
        return self._running

    def get_statistics(self) -> dict:
        return {
            "is_running": self._running,
            "total_alerts": self._total_alerts,
            "total_files_tracked": self._total_files_tracked,
            "watched_directories": len(self._observers),
            "files_threshold": self.files_threshold,
            "time_window": self.time_window,
        }


# ============================================================================
# TEST
# ============================================================================

def test_ransomware_monitor():
    """Test du moniteur ransomware."""
    import tempfile
    import shutil

    print("\n" + "=" * 60)
    print("🧪 TEST DU MONITEUR RANSOMWARE")
    print("=" * 60 + "\n")

    alerts = []

    def on_alert(alert_type, description):
        alerts.append((alert_type, description))
        print(f"   🚨 ALERTE : {alert_type}")
        print(f"      {description}\n")

    # Dossier temporaire
    temp_dir = tempfile.mkdtemp(prefix="mageni_ransom_")
    print(f"📁 Dossier de test : {temp_dir}\n")

    try:
        # Crée le moniteur avec un seuil bas pour le test
        monitor = RansomwareMonitor(
            on_alert=on_alert,
            files_threshold=5,  # Seuil bas pour test rapide
            time_window=5
        )

        # Test 1 : Démarrage
        print("🧪 Test 1 : Démarrage")
        assert monitor.start(paths=[temp_dir]) is True
        time.sleep(1)
        print(f"   ✅ Démarré\n")

        # Test 2 : Modification de fichiers (doit déclencher alerte)
        print("🧪 Test 2 : Rafale de modifications")
        for i in range(10):
            path = os.path.join(temp_dir, f"doc_{i}.docx")
            with open(path, "w") as f:
                f.write(f"contenu {i}")
            time.sleep(0.1)  # Petit délai pour que watchdog détecte

        time.sleep(2)  # Attend le traitement

        assert len(alerts) >= 1, "Aucune alerte déclenchée !"
        print(f"   ✅ {len(alerts)} alerte(s) déclenchée(s)\n")

        # Test 3 : Statistiques
        print("🧪 Test 3 : Statistiques")
        stats = monitor.get_statistics()
        for k, v in stats.items():
            print(f"   {k:25} : {v}")
        print()

        # Test 4 : Arrêt
        print("🧪 Test 4 : Arrêt")
        monitor.stop()
        assert monitor.is_running() is False
        print(f"   ✅ Arrêté\n")

        print("=" * 60)
        print("✅ TOUS LES TESTS PASSENT")
        print("=" * 60 + "\n")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    test_ransomware_monitor()
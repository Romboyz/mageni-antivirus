"""
Module de protection temps réel pour Mageni Antivirus.

Surveille les dossiers critiques et analyse les fichiers
dès qu'ils sont créés ou modifiés.

Utilise watchdog pour recevoir les événements du système de fichiers.

Notions utilisées :
- watchdog.observers.Observer (surveillance)
- watchdog.events.FileSystemEventHandler (événements)
- Threading (watchdog tourne déjà en thread)
- Debouncing (éviter les analyses répétées)
"""

import os
import time
import threading
import queue
from typing import List, Optional, Callable, Dict
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import (
    FileSystemEventHandler,
    FileCreatedEvent,
    FileModifiedEvent,
    FileMovedEvent,
)

from mageni_core.utils.logger import get_logger
from mageni_core.engine.scanner import Scanner
from mageni_core.engine.threat_analyzer import Verdict

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Dossiers surveillés par défaut (Windows)
DEFAULT_WATCH_PATHS = [
    os.path.expandvars(r"%USERPROFILE%\Downloads"),
    os.path.expandvars(r"%USERPROFILE%\Desktop"),
    os.path.expandvars(r"%USERPROFILE%\Documents"),
    os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
    os.path.expandvars(r"%TEMP%"),
]

# Extensions à ignorer (évite les faux positifs et le bruit)
IGNORE_EXTENSIONS = {
    '.tmp', '.temp', '.log', '.cache', '.bak', '.swp',
    '.lock', '.pid', '.part', '.crdownload', '.download',
    '.iso', '.vhd', '.vhdx',
    '.quarantine', '.infected',     # ← NOUVEAU
    '.pyc', '.pyo',                  # ← NOUVEAU
    '.db', '.db-journal', '.db-wal', '.db-shm',  # ← NOUVEAU
}

# Délai de debouncing (secondes) - évite d'analyser 10x le même fichier
DEBOUNCE_SECONDS = 2.0

# Délai d'attente avant analyse (le fichier doit être complètement écrit)
FILE_SETTLE_SECONDS = 1.0


# ============================================================================
# HANDLER D'ÉVÉNEMENTS
# ============================================================================

class MageniFileHandler(FileSystemEventHandler):
    """
    Handler qui reçoit les événements du système de fichiers.
    
    Note importante : les méthodes de ce handler sont appelées
    dans un thread séparé (celui de l'observer watchdog).
    On ne doit donc pas bloquer trop longtemps.
    """
    
    def __init__(self, protector: 'RealtimeProtector'):
        """
        Initialise le handler avec une référence au protector.
        
        Args:
            protector: Instance de RealtimeProtector pour traiter les événements
        """
        super().__init__()
        self.protector = protector
    
    def on_created(self, event):
        """Appelé quand un fichier/dossier est créé."""
        if event.is_directory:
            return
        self.protector._handle_file_event(event.src_path, "CREATE")
    
    def on_modified(self, event):
        """Appelé quand un fichier est modifié."""
        if event.is_directory:
            return
        self.protector._handle_file_event(event.src_path, "MODIFY")
    
    def on_moved(self, event):
        """Appelé quand un fichier est déplacé/renommé."""
        if event.is_directory:
            return
        self.protector._handle_file_event(event.dest_path, "MOVE")


# ============================================================================
# PROTECTEUR TEMPS RÉEL
# ============================================================================

class RealtimeProtector:
    """
    Protection temps réel via surveillance des fichiers.
    
    Responsabilités :
    - Surveiller N dossiers en parallèle
    - Analyser les nouveaux fichiers/modifiés
    - Appliquer les actions (quarantaine si infecté)
    - Débouncer les événements répétés
    """
    
    def __init__(self, 
                 scanner: Optional[Scanner] = None,
                 on_threat: Optional[Callable] = None):
        # Scanner partagé (d'abord !)
        if scanner is None:
            scanner = Scanner()
            scanner.initialize()
        self.scanner = scanner
        
        # Callback
        self.on_threat = on_threat
        
        # Observers watchdog
        self._observers: List[Observer] = []
        
        # État
        self._running = False
        
        # Debouncing
        self._recent_events: Dict[str, float] = {}
        self._debounce_lock = threading.Lock()

        # Anti-doublon
        self._alerted_files: Dict[str, float] = {}
        self._alerted_lock = threading.Lock()
        
        # Statistiques
        self._files_scanned = 0
        self._threats_found = 0
        self._events_received = 0
        self._events_skipped = 0

        # Événement d'arrêt pour les workers
        self._stop_event = threading.Event()

        # File d'attente et workers (APRÈS le scanner)
        self._queue = queue.Queue()
        self._workers = []
        self._num_workers = 2

        for i in range(self._num_workers):
            t = threading.Thread(
                target=self._worker_loop,
                daemon=True,
                name=f"MageniRealtimeWorker_{i}"
            )
            t.start()
            self._workers.append(t)
    
    def _should_skip_file(self, filepath: str) -> bool:
        """
        Détermine si un fichier doit être ignoré.
        
        ⚠️ CRITIQUE : ignore tout ce qui est dans le dossier Mageni
        (data/, quarantine/, db, etc.) pour éviter la boucle infinie
        de quarantaine.
        """
        filename = os.path.basename(filepath).lower()
        ext = os.path.splitext(filepath)[1].lower()

        # === PROTECTION CONTRE LA BOUCLE INFINIE ===
        try:
            from config import DATA_DIR
            filepath_norm = os.path.normpath(filepath).lower()
            data_dir_norm = os.path.normpath(DATA_DIR).lower()
            
            # Ignore TOUT ce qui est dans data/ (quarantaine, cache, db, logs)
            if filepath_norm.startswith(data_dir_norm):
                return True
            
            # Ignore tout le dossier Mageni (code source, venv, dist)
            mageni_dir = os.path.dirname(DATA_DIR).lower()
            if filepath_norm.startswith(mageni_dir):
                return True
        except Exception:
            pass

        # Fichiers .quarantine ou .infected
        if ext in ('.quarantine', '.infected'):
            return True
        
        # Fichiers de base de données SQLite
        if filename.startswith('mageni.db'):
            return True
        
        # Fichiers temporaires Office
        if filename.startswith('~$') or filename.startswith('~'):
            return True
        
        # Extension ignorée
        if ext in IGNORE_EXTENSIONS:
            return True
        
        # Fichiers système Unix
        if filename.startswith('.'):
            return True
        
        # N'existe plus
        if not os.path.exists(filepath):
            return True
        
        # Trop gros
        try:
            if os.path.getsize(filepath) > 500 * 1024 * 1024:
                return True
        except OSError:
            return True
        
        return False
    
    def _is_debounced(self, filepath: str) -> bool:
        """
        Vérifie si un événement doit être débouncé (ignoré).
        
        On ignore les événements trop rapprochés pour le même fichier
        (ex : un fichier en cours d'écriture génère plusieurs MODIFY).
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            True si on doit ignorer (débouncé)
        """
        now = time.time()
        
        with self._debounce_lock:
            # Nettoie les vieilles entrées
            expired = [
                k for k, v in self._recent_events.items()
                if now - v > DEBOUNCE_SECONDS * 5
            ]
            for k in expired:
                del self._recent_events[k]
            
            # Vérifie si on a traité ce fichier récemment
            last_time = self._recent_events.get(filepath, 0)
            if now - last_time < DEBOUNCE_SECONDS:
                return True
            
            # Enregistre
            self._recent_events[filepath] = now
            return False
    
    def _handle_file_event(self, filepath: str, event_type: str) -> None:
        """
        Traite un événement de fichier.
        
        Cette méthode est appelée par le handler watchdog.
        On la délègue à un thread séparé pour ne pas bloquer.
        
        Args:
            filepath: Chemin du fichier
            event_type: CREATE, MODIFY ou MOVE
        """
        self._events_received += 1
        
        # Vérifications rapides
        if self._should_skip_file(filepath):
            self._events_skipped += 1
            return
        
        if self._is_debounced(filepath):
            self._events_skipped += 1
            logger.debug(f"⏭️ Débouncé : {filepath}")
            return
        
        # Ajoute le fichier à la file d'attente (pas de thread par fichier)
        self._queue.put((filepath, event_type))

    def _worker_loop(self):
        """Boucle de traitement des fichiers dans la file d'attente."""
        while not self._stop_event.is_set():
            try:
                filepath, event_type = self._queue.get(timeout=1)
                try:
                    self._analyze_file_safely(filepath, event_type)
                except Exception as e:
                    logger.error(f"Erreur worker analyse {filepath} : {e}")
                finally:
                    self._queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Erreur worker loop : {e}")
    
    def _analyze_file_safely(self, filepath: str, event_type: str) -> None:
        """
        Analyse un fichier en arrière-plan.
        
        Args:
            filepath: Chemin du fichier
            event_type: Type d'événement (pour les logs)
        """
        try:
            # Attend que le fichier soit complètement écrit
            time.sleep(FILE_SETTLE_SECONDS)
            
            # Vérifie que le fichier existe toujours
            if not os.path.exists(filepath):
                return
            
            logger.debug(f"🔍 Analyse temps réel [{event_type}] : {filepath}")
            
            # Analyse via le scanner
            result = self.scanner.scan_file(filepath)
            self._files_scanned += 1
            
            # Si menace détectée
            if result.verdict != Verdict.CLEAN:
                # Anti-doublon : ne pas ré-alerter le même fichier dans les 30s
                now = time.time()
                with self._alerted_lock:
                    last = self._alerted_files.get(filepath, 0)
                    if now - last < 30:
                        logger.debug(f"⏭️ Alerte déjà envoyée : {filepath}")
                        return
                    self._alerted_files[filepath] = now
                
                self._threats_found += 1
                logger.warning(
                    f"🚨 MENACE TEMPS RÉEL : {filepath} "
                    f"({result.verdict.value}, score={result.score})"
                )
                
                # Appel du callback
                if self.on_threat:
                    try:
                        self.on_threat(filepath, result)
                    except Exception as e:
                        logger.error(f"❌ Erreur callback menace : {e}")
            else:
                logger.debug(f"✅ Fichier sain : {filepath}")
                
        except Exception as e:
            logger.error(f"❌ Erreur analyse temps réel : {e}")
    
    def start(self, paths: Optional[List[str]] = None) -> bool:
        """Démarre la protection temps réel."""
        if self._running:
            logger.warning("⚠️ Protection temps réel déjà active")
            return False

        # Réinitialise l'événement d'arrêt
        self._stop_event.clear()

        paths = paths or DEFAULT_WATCH_PATHS
        valid_paths = [p for p in paths if os.path.exists(p)]

        if not valid_paths:
            logger.error("❌ Aucun dossier valide à surveiller")
            return False

        logger.info(f"🛡️ Démarrage de la protection temps réel")
        logger.info(f"   Dossiers surveillés : {len(valid_paths)}")

        for path in valid_paths:
            try:
                handler = MageniFileHandler(self)
                observer = Observer()
                observer.schedule(handler, path, recursive=True)
                observer.start()
                self._observers.append(observer)
                logger.info(f"   ✅ Surveillance : {path}")
            except Exception as e:
                logger.error(f"   ❌ Impossible de surveiller {path} : {e}")

        if not self._observers:
            logger.error("❌ Aucun observer démarré")
            return False

        self._running = True
        logger.info("✅ Protection temps réel active")
        return True
    
    def stop(self):
        if not self._running:
            return

        logger.info("⏹️ Arrêt de la protection temps réel...")

        # Arrête les observers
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

        # Demande l'arrêt des workers
        self._stop_event.set()

        # Attend que la file d'attente soit vide (max 10s)
        try:
            self._queue.join()
        except Exception:
            pass

        self._running = False
        logger.info("✅ Protection temps réel arrêtée")
    
    def is_running(self) -> bool:
        """Vérifie si la protection est active."""
        return self._running
    
    def get_statistics(self) -> dict:
        """Retourne les statistiques de la protection temps réel."""
        return {
            'is_running': self._running,
            'watched_directories': len(self._observers),
            'events_received': self._events_received,
            'events_skipped': self._events_skipped,
            'files_scanned': self._files_scanned,
            'threats_found': self._threats_found
        }
    
    def get_watched_paths(self) -> List[str]:
        """Retourne les dossiers actuellement surveillés."""
        paths = []
        for observer in self._observers:
            try:
                for watch in observer.watches.values():
                    paths.append(str(watch.path))
            except Exception:
                pass
        return paths


# ============================================================================
# TEST
# ============================================================================

def test_realtime_protector():
    """Test de la protection temps réel."""
    print("\n" + "="*60)
    print("🧪 TEST DE LA PROTECTION TEMPS RÉEL")
    print("="*60 + "\n")
    
    import tempfile
    import shutil
    
    # Crée un dossier de test
    test_dir = tempfile.mkdtemp(prefix="mageni_realtime_")
    print(f"📁 Dossier de test : {test_dir}\n")
    
    # Compteur de menaces
    threats_detected = []
    
    def on_threat(filepath, result):
        threats_detected.append((filepath, result))
        print(f"   🚨 CALLBACK : {os.path.basename(filepath)} "
              f"({result.verdict.value})")
    
    # Crée le protecteur
    protector = RealtimeProtector(on_threat=on_threat)
    
    # Test 1 : Démarrage
    print("🧪 Test 1 : Démarrage")
    success = protector.start(paths=[test_dir])
    print(f"   Démarré : {success}")
    print(f"   Running : {protector.is_running()}\n")
    
    time.sleep(1)
    
    # Test 2 : Création d'un fichier sain
    print("🧪 Test 2 : Fichier sain")
    clean_file = os.path.join(test_dir, "clean.txt")
    with open(clean_file, 'w') as f:
        f.write("Contenu inoffensif")
    print(f"   Fichier créé : {clean_file}")
    time.sleep(3)
    print()
    
    # Test 3 : Création d'un fichier suspect
    print("🧪 Test 3 : Fichier suspect (double extension)")
    bad_file = os.path.join(test_dir, "photo.jpg.exe")
    with open(bad_file, 'w') as f:
        f.write("fake")
    print(f"   Fichier créé : {bad_file}")
    time.sleep(3)
    print()
    
    # Test 4 : Statistiques
    print("🧪 Test 4 : Statistiques")
    stats = protector.get_statistics()
    for k, v in stats.items():
        print(f"   {k:22} : {v}")
    print()
    
    # Test 5 : Menaces détectées via callback
    print("🧪 Test 5 : Callbacks déclenchés")
    print(f"   Total callbacks : {len(threats_detected)}")
    for path, result in threats_detected:
        print(f"   - {os.path.basename(path)} -> {result.verdict.value}")
    print()
    
    # Test 6 : Arrêt
    print("🧪 Test 6 : Arrêt")
    protector.stop()
    print(f"   Running : {protector.is_running()}\n")
    
    # Nettoyage
    shutil.rmtree(test_dir, ignore_errors=True)
    print(f"🗑️  Dossier de test supprimé")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_realtime_protector()
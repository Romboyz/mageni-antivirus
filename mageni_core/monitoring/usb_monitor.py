"""
Module de surveillance des clés USB pour Mageni Antivirus.

Détecte le branchement/débranchement des périphériques USB et
déclenche automatiquement une analyse.

Sur Windows, on utilise psutil pour lister les partitions montées
et détecter les nouvelles. Le principe est un polling périodique
toutes les N secondes.

Notions utilisées :
- psutil (énumération des disques)
- Threading (surveillance en arrière-plan)
- Diff de sets (détection nouveaux/disparus)
- Callbacks (notification)
"""

import os
import time
import threading
import string
from typing import List, Optional, Callable, Set, Dict

import psutil

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Intervalle de vérification (secondes)
POLL_INTERVAL = 5

# Types de périphériques USB (identifiants Windows)
USB_DRIVE_TYPES = {'removable', 'unknown'}

# Taille minimale d'un disque à considérer (en octets)
MIN_DRIVE_SIZE = 1024 * 1024  # 1 Mo


# ============================================================================
# SURVEILLANT USB
# ============================================================================

class USBMonitor:
    """
    Surveillant des périphériques USB.
    
    Détecte en temps quasi-réel :
    - Branchement d'une nouvelle clé USB
    - Débranchement d'une clé existante
    
    Utilise un thread en arrière-plan avec polling.
    """
    
    def __init__(self,
                 on_connect: Optional[Callable[[str], None]] = None,
                 on_disconnect: Optional[Callable[[str], None]] = None,
                 poll_interval: int = POLL_INTERVAL):
        """
        Initialise le surveillant USB.
        
        Args:
            on_connect: Callback appelé au branchement (reçoit le chemin)
            on_disconnect: Callback appelé au débranchement
            poll_interval: Intervalle de vérification (secondes)
        """
        self.on_connect = on_connect
        self.on_disconnect = on_disconnect
        self.poll_interval = poll_interval
        
        # État interne
        self._known_drives: Set[str] = set()
        self._drives_info: Dict[str, dict] = {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
    
    # ========================================================================
    # DÉTECTION DES LECTEURS
    # ========================================================================
    
    def _get_current_drives(self) -> Dict[str, dict]:
        """
        Récupère tous les lecteurs actuellement montés sur Windows.
        
        Returns:
            Dictionnaire {chemin: infos}
        """
        drives = {}
        
        try:
            partitions = psutil.disk_partitions(all=False)
            
            for partition in partitions:
                try:
                    # Filtre les lecteurs USB (removable ou unknown)
                    opts = partition.opts.lower()
                    is_removable = (
                        'removable' in partition.opts.lower() or
                        partition.fstype in ('FAT32', 'exFAT', 'FAT', '') or
                        self._is_removable_by_type(partition.device)
                    )
                    
                    if not is_removable:
                        continue
                    
                    # Récupère l'espace disque
                    try:
                        usage = psutil.disk_usage(partition.mountpoint)
                    except (PermissionError, OSError):
                        continue
                    
                    # Ignore les très petits volumes
                    if usage.total < MIN_DRIVE_SIZE:
                        continue
                    
                    drives[partition.mountpoint] = {
                        'device': partition.device,
                        'mountpoint': partition.mountpoint,
                        'fstype': partition.fstype,
                        'total': usage.total,
                        'free': usage.free,
                        'used': usage.used
                    }
                    
                except (PermissionError, OSError):
                    continue
            
        except Exception as e:
            logger.debug(f"Erreur énumération lecteurs : {e}")
        
        return drives
    
    def _is_removable_by_type(self, device: str) -> bool:
        """
        Vérifie si un device est de type amovible via l'API Windows.
        
        Args:
            device: Nom du device (ex: 'E:\\')
        
        Returns:
            True si amovible
        """
        if os.name != 'nt':
            return False
        
        try:
            import ctypes
            DRIVE_REMOVABLE = 2
            DRIVE_FIXED = 3
            
            drive_type = ctypes.windll.kernel32.GetDriveTypeW(device)
            return drive_type == DRIVE_REMOVABLE
        except Exception:
            return False
    
    # ========================================================================
    # SURVEILLANCE
    # ========================================================================
    
    def _check_for_changes(self) -> None:
        """
        Vérifie les changements dans la liste des lecteurs.
        
        Détecte les ajouts (branchement) et retraits (débranchement).
        """
        current_drives = self._get_current_drives()
        current_paths = set(current_drives.keys())
        
        # Nouveaux lecteurs (branchement)
        new_drives = current_paths - self._known_drives
        for path in new_drives:
            info = current_drives[path]
            logger.info(f"🔌 Clé USB détectée : {path} "
                        f"({self._format_size(info['total'])})")
            self._drives_info[path] = info
            
            if self.on_connect:
                try:
                    self.on_connect(path)
                except Exception as e:
                    logger.error(f"❌ Erreur callback connexion : {e}")
        
        # Lecteurs disparus (débranchement)
        removed_drives = self._known_drives - current_paths
        for path in removed_drives:
            logger.info(f"🔌 Clé USB retirée : {path}")
            self._drives_info.pop(path, None)
            
            if self.on_disconnect:
                try:
                    self.on_disconnect(path)
                except Exception as e:
                    logger.error(f"❌ Erreur callback déconnexion : {e}")
        
        # Met à jour l'état
        self._known_drives = current_paths
    
    def _format_size(self, size_bytes: int) -> str:
        """Formate une taille en unité lisible."""
        for unit in ['o', 'Ko', 'Mo', 'Go', 'To']:
            if size_bytes < 1024:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024
        return f"{size_bytes:.1f} Po"
    
    def _run_loop(self) -> None:
        """Boucle principale du thread de surveillance."""
        logger.info("🔄 Surveillance USB démarrée")
        
        # Établit l'état initial (sans déclencher de callbacks)
        self._known_drives = set(self._get_current_drives().keys())
        logger.info(f"   Lecteurs USB présents : {len(self._known_drives)}")
        
        while not self._stop_event.is_set():
            try:
                self._check_for_changes()
            except Exception as e:
                logger.error(f"❌ Erreur dans la boucle de surveillance : {e}")
            
            # Attend l'intervalle (ou l'arrêt)
            self._stop_event.wait(timeout=self.poll_interval)
        
        logger.info("⏹️ Surveillance USB arrêtée")
    
    # ========================================================================
    # API PUBLIQUE
    # ========================================================================
    
    def start(self) -> bool:
        """
        Démarre la surveillance.
        
        Returns:
            True si le démarrage a réussi
        """
        if self._running:
            logger.warning("⚠️ Surveillance déjà active")
            return False
        
        self._running = True
        self._stop_event.clear()
        
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="MageniUSBMonitor"
        )
        self._thread.start()
        
        logger.info("▶️ Surveillance USB démarrée")
        return True

    def trigger_initial_scan(self):
        """
        Déclenche manuellement le callback pour les lecteurs déjà présents.
        
        Utile quand on démarre Mageni alors qu'une clé est déjà branchée.
        """
        drives = self._get_current_drives()      # ← n'existe pas ici
        for path in drives.keys():
            logger.info(f"📀 Clé USB déjà branchée : {path}")
            if self.on_connect:                   # ← n'existe pas ici
                try:
                    self.on_connect(path)
                except Exception as e:
                    logger.error(f"Erreur callback initial : {e}")
    
    def stop(self) -> None:
        """Arrête la surveillance."""
        if not self._running:
            return
        
        logger.info("⏹️ Arrêt de la surveillance USB...")
        self._stop_event.set()
        self._running = False
        
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=10)
        
        logger.info("✅ Surveillance USB arrêtée")
    
    def is_running(self) -> bool:
        """Vérifie si la surveillance est active."""
        return self._running
    
    def get_current_drives(self) -> List[Dict]:
        """
        Retourne la liste des lecteurs USB actuellement connectés.
        
        Returns:
            Liste des infos sur les lecteurs USB
        """
        return list(self._get_current_drives().values())
    
    def get_known_drives(self) -> List[str]:
        """Retourne les chemins des lecteurs connus."""
        return list(self._known_drives)


# ============================================================================
# HELPER : SCAN AUTOMATIQUE USB
# ============================================================================

class AutoUSBCanner:
    """
    Combine USBMonitor + Scanner pour analyser automatiquement
    les clés USB au branchement.
    """
    
    def __init__(self, scan_callback: Callable[[str], List]):
        """
        Initialise le scanner automatique.
        
        Args:
            scan_callback: Fonction à appeler pour scanner une clé
                           Signature: callback(path) -> List[AnalysisResult]
        """
        self.scan_callback = scan_callback
        self.monitor = USBMonitor(
            on_connect=self._on_usb_connected,
            on_disconnect=self._on_usb_disconnected
        )
        self._scan_history: List[dict] = []
    
    def _on_usb_connected(self, path: str) -> None:
        """Appelé quand une clé USB est branchée."""
        logger.warning(f"🚨 Scan automatique déclenché sur {path}")
        
        # Lance le scan dans un thread séparé pour ne pas bloquer
        # la surveillance (une clé peut contenir des milliers de fichiers)
        def run_scan():
            try:
                results = self.scan_callback(path)
                threats = [r for r in results if r.verdict.value != "CLEAN"]
                
                self._scan_history.append({
                    'path': path,
                    'timestamp': time.time(),
                    'threats_found': len(threats),
                    'results': results
                })
                
                if threats:
                    logger.warning(
                        f"🚨 {len(threats)} menaces trouvées sur {path} !"
                    )
                else:
                    logger.info(f"✅ Clé {path} saine")
                    
            except Exception as e:
                logger.error(f"❌ Erreur scan USB : {e}")
        
        thread = threading.Thread(target=run_scan, daemon=True,
                                    name=f"USBScan_{path.replace(':', '')}")
        thread.start()
    
    def _on_usb_disconnected(self, path: str) -> None:
        """Appelé quand une clé USB est retirée."""
        logger.info(f"🔌 Clé retirée : {path}")
    
    def start(self) -> bool:
        """Démarre la surveillance + scan auto."""
        return self.monitor.start()

    def stop(self) -> None:
        """Arrête la surveillance."""
        self.monitor.stop()
    
    def is_running(self) -> bool:
        """État de la surveillance."""
        return self.monitor.is_running()
    
    def get_scan_history(self) -> List[dict]:
        """Historique des scans automatiques."""
        return self._scan_history.copy()


# ============================================================================
# TEST
# ============================================================================

def test_usb_monitor():
    """Test du surveillant USB."""
    print("\n" + "="*60)
    print("🧪 TEST DU SURVEILLANT USB")
    print("="*60 + "\n")
    
    # Callbacks de test
    def on_connect(path):
        print(f"   ✅ CONNEXION : {path}")
    
    def on_disconnect(path):
        print(f"   ❌ DÉCONNEXION : {path}")
    
    # Test 1 : Détection des lecteurs actuels
    print("🧪 Test 1 : Lecteurs USB actuels")
    monitor = USBMonitor(on_connect=on_connect, on_disconnect=on_disconnect)
    drives = monitor.get_current_drives()
    print(f"   Nombre de lecteurs USB : {len(drives)}")
    for d in drives:
        print(f"   - {d['mountpoint']} ({d['fstype']}, "
              f"{d['total']/(1024**3):.2f} Go)")
    print()
    
    # Test 2 : Démarrage surveillance
    print("🧪 Test 2 : Démarrage de la surveillance")
    monitor.start()
    print(f"   Actif : {monitor.is_running()}\n")
    
    # Test 3 : Surveillance passive (5 secondes)
    print("🧪 Test 3 : Surveillance pendant 5 secondes...")
    print("   (Branchez/débranchez une clé USB pour tester)")
    
    try:
        time.sleep(5)
    except KeyboardInterrupt:
        print("\n   Test interrompu")
    
    print(f"   Toujours actif : {monitor.is_running()}\n")
    
    # Test 4 : Arrêt
    print("🧪 Test 4 : Arrêt")
    monitor.stop()
    print(f"   Actif : {monitor.is_running()}\n")
    
    # Test 5 : AutoUSBCanner (sans scan réel)
    print("🧪 Test 5 : AutoUSBCanner")
    
    def fake_scan(path):
        print(f"      [Scan simulé de {path}]")
        return []
    
    auto_scanner = AutoUSBCanner(scan_callback=fake_scan)
    auto_scanner.start()
    print(f"   Actif : {auto_scanner.is_running()}")
    time.sleep(2)
    auto_scanner.stop()
    print(f"   Historique scans : {len(auto_scanner.get_scan_history())}\n")
    
    print("="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_usb_monitor()
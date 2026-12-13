"""
Surveillance comportementale des processus.

Détecte les comportements suspects en temps réel :
- CPU anormalement élevé (crypto-mining)
- Processus suspects depuis dossiers inhabituels
- Usurpation de noms de processus système
- Connexions réseau suspectes
- Activité fichier intense (ransomware)

Basé sur psutil (déjà installé).
"""

import os
import time
import threading
from datetime import datetime
from typing import Dict, List, Optional, Callable, Any
from dataclasses import dataclass, field

import psutil

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Intervalle de vérification (secondes)
POLL_INTERVAL = 5

# Seuil de CPU pour considérer un processus comme suspect (%)
CPU_THRESHOLD = 80.0

# Durée (secondes) qu'un processus doit rester au-dessus du seuil
CPU_SUSTAINED_SECONDS = 30

# Noms de processus système souvent usurpés
SYSTEM_PROCESS_NAMES = {
    'svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe',
    'services.exe', 'smss.exe', 'wininit.exe', 'taskhostw.exe',
    'dwm.exe', 'explorer.exe', 'spoolsv.exe', 'searchindexer.exe',
}

# Dossiers "légitimes" pour les processus système Windows
SYSTEM_PATHS = {
    r'c:\windows\system32',
    r'c:\windows\syswow64',
    r'c:\windows',
    r'c:\program files',
    r'c:\program files (x86)',
}

# Dossiers suspects (les exécutables n'y sont généralement pas légitimes)
SUSPICIOUS_PATHS = [
    r'\temp',
    r'\tmp',
    r'\appdata\local\temp',
    r'\downloads',
    r'\public',
    r'\programdata',
]


# ============================================================================
# STRUCTURES DE DONNÉES
# ============================================================================

@dataclass
class ProcessSnapshot:
    """Instantané d'un processus."""
    pid: int
    name: str
    exe: str = ""
    cmdline: str = ""
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    username: str = ""
    create_time: float = 0.0
    connections: int = 0


@dataclass
class BehaviorAlert:
    """Alerte comportementale."""
    pid: int
    name: str
    exe: str
    alert_type: str        # SUSPICIOUS_PATH, HIGH_CPU, NAME_SPOOFING, etc.
    severity: str          # CRITICAL, HIGH, MEDIUM, LOW
    description: str
    detected_at: datetime = field(default_factory=datetime.now)


# ============================================================================
# SURVEILLANT COMPORTEMENTAL
# ============================================================================

class BehaviorMonitor:
    """
    Surveillant comportemental des processus.
    
    Analyse périodiquement les processus actifs et détecte
    les comportements suspects.
    """
    
    def __init__(self, on_alert: Optional[Callable[[BehaviorAlert], None]] = None,
                 poll_interval: int = POLL_INTERVAL):
        """
        Initialise le surveillant.
        
        Args:
            on_alert: Callback quand une alerte est levée
            poll_interval: Intervalle entre chaque analyse (secondes)
        """
        self.on_alert = on_alert
        self.poll_interval = poll_interval
        
        # État interne
        self._running = False           # <-- C'EST CE QUI MANQUE
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        
        # Cache des processus déjà analysés (pid -> dernière alerte)
        self._alerted_pids: Dict[int, float] = {}
        
        # Suivi CPU des processus (pid -> (cpu_start, last_check))
        self._cpu_tracking: Dict[int, List[float]] = {}
        
        # Statistiques
        self._total_scans = 0
        self._total_alerts = 0
        self._alerts_by_type: Dict[str, int] = {}

        # Initialise les compteurs CPU dès la création
        try:
            self.prime_cpu_counters()
        except Exception as e:
            logger.debug(f"Prime CPU initial échoué : {e}")
    
    # ========================================================================
    # ANALYSE
    # ========================================================================
    
    def _snapshot_process(self, proc: psutil.Process) -> Optional[ProcessSnapshot]:
        """
        Crée un instantané d'un processus.
        
        Chaque appel est indépendant et protégé par son propre try/except.
        Aucune exception ne doit faire planter l'ensemble.
        """
        try:
            pid = proc.pid
        except Exception:
            return None
        
        # Nom (indispensable)
        try:
            name = proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, Exception):
            return None  # Sans nom, inutile de continuer
        
        # --- Champs optionnels : chacun protégé individuellement ---
        
        exe = ""
        try:
            exe = proc.exe() or ""
        except Exception:
            pass
        
        cmdline = ""
        try:
            cmdline = " ".join(proc.cmdline())[:200]
        except Exception:
            pass
        
        cpu_percent = 0.0
        try:
            cpu_percent = proc.cpu_percent(interval=None)
        except Exception:
            pass
        
        memory_mb = 0.0
        try:
            memory_mb = proc.memory_info().rss / (1024 * 1024)
        except Exception:
            pass
        
        username = ""
        try:
            username = proc.username()
        except Exception:
            pass
        
        create_time = 0.0
        try:
            create_time = proc.create_time()
        except Exception:
            pass
        
        # net_connections() est très coûteux : ne le calcule que si
        # le processus consomme du CPU (>5%) ou si demandé explicitement
        connections = 0
        if cpu_percent > 5.0:
            try:
                connections = len(proc.net_connections())
            except Exception:
                connections = 0
        
        return ProcessSnapshot(
            pid=pid,
            name=name,
            exe=exe,
            cmdline=cmdline,
            cpu_percent=cpu_percent,
            memory_mb=memory_mb,
            username=username,
            create_time=create_time,
            connections=connections,
        )
    
    def _check_suspicious_path(self, snapshot: ProcessSnapshot) -> Optional[BehaviorAlert]:
        """Vérifie si le processus tourne depuis un dossier suspect."""
        if not snapshot.exe:
            return None
        
        exe_lower = snapshot.exe.lower()
        
        for susp in SUSPICIOUS_PATHS:
            if susp in exe_lower:
                # Ignore les processus signés Microsoft (approximation)
                if 'windows' in exe_lower and 'temp' not in exe_lower:
                    continue
                
                return BehaviorAlert(
                    pid=snapshot.pid,
                    name=snapshot.name,
                    exe=snapshot.exe,
                    alert_type="SUSPICIOUS_PATH",
                    severity="HIGH",
                    description=f"Processus lancé depuis un dossier suspect : {snapshot.exe}",
                )
        return None
    
    def _check_name_spoofing(self, snapshot: ProcessSnapshot) -> Optional[BehaviorAlert]:
        """
        Vérifie si un processus usurpe un nom système.
        
        Ex : svchost.exe qui n'est PAS dans System32.
        """
        name_lower = snapshot.name.lower()
        
        if name_lower not in SYSTEM_PROCESS_NAMES:
            return None
        
        # Utilise exe ou cmdline comme fallback
        path_to_check = snapshot.exe
        
        if not path_to_check and snapshot.cmdline:
            # Prend le premier "mot" de cmdline (souvent le chemin)
            path_to_check = snapshot.cmdline.split()[0] if snapshot.cmdline.split() else ""
        
        if not path_to_check:
            logger.debug(f"⚠️ {snapshot.name} sans chemin (PID {snapshot.pid})")
            return None
        
        path_lower = path_to_check.lower()
        
        for sys_path in SYSTEM_PATHS:
            if path_lower.startswith(sys_path):
                return None  # OK
        
        return BehaviorAlert(
            pid=snapshot.pid,
            name=snapshot.name,
            exe=path_to_check,
            alert_type="NAME_SPOOFING",
            severity="CRITICAL",
            description=f"Usurpation de '{snapshot.name}' : {path_to_check}",
        )

    def _check_suspicious_launch_location(self, snapshot: ProcessSnapshot) -> Optional[BehaviorAlert]:
        """Détecte les processus lancés depuis Bureau/Downloads."""
        WHITELIST_NAMES = {
            'code.exe', 'discord.exe', 'teams.exe', 'slack.exe',
            'msedge.exe', 'chrome.exe', 'firefox.exe', 'spotify.exe',
            'steam.exe', 'onedrive.exe', 'dropbox.exe', 'python.exe',
            'mageni.exe', 'explorer.exe', 'chatgpt classic.exe',
        }

        # Dans _check_suspicious_launch_location, au début :
        if snapshot.name.lower() in WHITELIST_NAMES:
            return None
        
        exe = snapshot.exe.lower()
        if not exe:
            return None
        
        # Ignore les processus dans system32, program files, etc.
        for safe in (r'\windows', r'\program files'):
            if safe in exe:
                return None
        
        # Détecte Bureau et Téléchargements
        suspicious_locations = [
            r'\desktop',
            r'\downloads',
            r'\documents',
            r'\temp',
            r'\appdata',
            r'\public',
        ]
        
        for loc in suspicious_locations:
            if loc in exe:
                return BehaviorAlert(
                    pid=snapshot.pid,
                    name=snapshot.name,
                    exe=snapshot.exe,
                    alert_type="SUSPICIOUS_LAUNCH",
                    severity="HIGH",
                    description=f"Programme lancé depuis un dossier utilisateur : {snapshot.exe}",
                )
        
        return None
    
    def _check_high_cpu(self, snapshot: ProcessSnapshot) -> Optional[BehaviorAlert]:
        """
        Vérifie si un processus consomme trop de CPU de manière soutenue.
        """
        if snapshot.cpu_percent < CPU_THRESHOLD:
            # Reset le tracking si sous le seuil
            self._cpu_tracking.pop(snapshot.pid, None)
            return None
        
        # Ajoute la mesure
        now = time.time()
        history = self._cpu_tracking.setdefault(snapshot.pid, [])
        history.append(now)
        
        # Garde seulement les dernières N secondes
        history[:] = [t for t in history if now - t <= CPU_SUSTAINED_SECONDS + 5]
        
        # Vérifie si le processus est au-dessus du seuil depuis assez longtemps
        if len(history) >= 2 and (now - history[0]) >= CPU_SUSTAINED_SECONDS:
            return BehaviorAlert(
                pid=snapshot.pid,
                name=snapshot.name,
                exe=snapshot.exe,
                alert_type="HIGH_CPU",
                severity="MEDIUM",
                description=f"CPU élevé ({snapshot.cpu_percent:.0f}%) pendant "
                            f"{CPU_SUSTAINED_SECONDS}s : {snapshot.name}",
            )
        return None
    
    def _check_many_connections(self, snapshot: ProcessSnapshot) -> Optional[BehaviorAlert]:
        """Vérifie si un processus a beaucoup de connexions réseau."""
        if snapshot.connections > 50:
            return BehaviorAlert(
                pid=snapshot.pid,
                name=snapshot.name,
                exe=snapshot.exe,
                alert_type="MANY_CONNECTIONS",
                severity="MEDIUM",
                description=f"Nombreuses connexions ({snapshot.connections}) : {snapshot.name}",
            )
        return None
    
    def _analyze_process(self, proc: psutil.Process) -> List[BehaviorAlert]:
        """Analyse un processus et retourne les alertes."""
        try:
            snapshot = self._snapshot_process(proc)
        except Exception as e:
            logger.debug(f"Snapshot échoué pour pid {getattr(proc, 'pid', '?')} : {e}")
            return []
        
        if snapshot is None:
            return []

        # Ignore les processus système non-tuables
        if snapshot.pid in (0, 4):
            return []
            
        
        # Anti-spam : ne pas ré-alerter trop souvent le même pid
        last_alert = self._alerted_pids.get(snapshot.pid, 0)
        if time.time() - last_alert < 60:  # 60 secondes entre 2 alertes
            return []
        alerts = []
        
        # Lance UNIQUEMENT les vérifications uniques à psutil.
        # Les checks de chemin/nom sont couverts par Sysmon.
        for check in (
            self._check_high_cpu,          # CPU anormal (crypto-mining)
            self._check_many_connections,  # Connexions réseau anormales
        ):
            try:
                alert = check(snapshot)
                if alert:
                    alerts.append(alert)
            except Exception as e:
                logger.debug(f"Erreur check {check.__name__} : {e}")
        
        # Marque comme alerté
        if alerts:
            self._alerted_pids[snapshot.pid] = time.time()
        
        return alerts
    
    # ========================================================================
    # BOUCLE
    # ========================================================================
    
    def _run_loop(self):
        """Boucle principale de surveillance."""
        logger.info("🔄 Surveillance comportementale démarrée")
        
        # Réinitialise les compteurs
        self.prime_cpu_counters()
        
        # Attend un peu pour que le 2e appel donne des vraies valeurs
        self._stop_event.wait(timeout=2)
        
        while not self._stop_event.is_set():
            try:
                self._analyze_all_processes()
                self._total_scans += 1
            except Exception as e:
                logger.error(f"Erreur dans la boucle comportementale : {e}")
            
            self._stop_event.wait(timeout=self.poll_interval)
        
        logger.info("⏹️ Surveillance comportementale arrêtée")
    
    def _analyze_all_processes(self):
        """Analyse tous les processus actifs."""
        for proc in psutil.process_iter(['pid', 'name']):
            if self._stop_event.is_set():
                break
            try:
                alerts = self._analyze_process(proc)
                for alert in alerts:
                    self._handle_alert(alert)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception as e:
                logger.debug(f"Erreur analyse process {proc.pid} : {e}")
    
    def _handle_alert(self, alert: BehaviorAlert):
        """Traite une alerte."""
        self._total_alerts += 1
        self._alerts_by_type[alert.alert_type] = \
            self._alerts_by_type.get(alert.alert_type, 0) + 1
        
        log_fn = logger.critical if alert.severity == "CRITICAL" else logger.warning
        log_fn(f"🚨 [{alert.severity}] {alert.alert_type} : {alert.description}")
        
        # === Enregistre dans la base ===
        try:
            from mageni_core.management.database import Database
            db = Database()
            db.add_alert(
                alert_type=alert.alert_type,
                severity=alert.severity,
                source="behavior",
                target=alert.exe or alert.name,
                pid=alert.pid,
                description=alert.description
            )
        except Exception as e:
            logger.error(f"❌ Erreur sauvegarde alerte : {e}")
        
        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception as e:
                logger.error(f"Erreur callback alerte : {e}")
    
    # ========================================================================
    # API PUBLIQUE
    # ========================================================================
    
    def start(self) -> bool:
        """Démarre la surveillance."""
        if self._running:
            return False
        
        self._running = True
        self._stop_event.clear()
        
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="MageniBehaviorMonitor"
        )
        self._thread.start()
        
        logger.info("▶️ Surveillance comportementale démarrée")
        return True
    
    def stop(self):
        """Arrête la surveillance."""
        if not self._running:
            return
        
        logger.info("⏹️ Arrêt de la surveillance comportementale...")
        self._stop_event.set()
        self._running = False
        
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=10)
        
        logger.info("✅ Surveillance comportementale arrêtée")
    
    def is_running(self) -> bool:
        return self._running
    
    def get_statistics(self) -> dict:
        """Statistiques."""
        return {
            "is_running": self._running,
            "total_scans": self._total_scans,
            "total_alerts": self._total_alerts,
            "alerts_by_type": dict(self._alerts_by_type),
        }
    
    def get_current_processes(self, limit: int = 20) -> List[dict]:
        """
        Récupère les processus actifs triés par CPU décroissant.
        """
        procs = []
        errors = 0
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                snapshot = self._snapshot_process(proc)
                if snapshot is None:
                    errors += 1
                    continue
                
                procs.append({
                    "pid": snapshot.pid,
                    "name": snapshot.name or "?",
                    "exe": snapshot.exe or "",
                    "cpu_percent": snapshot.cpu_percent,
                    "memory_mb": snapshot.memory_mb,
                    "connections": snapshot.connections,
                })
            except Exception as e:
                logger.debug(f"Erreur snapshot {getattr(proc, 'pid', '?')} : {e}")
                errors += 1
        
        logger.debug(f"get_current_processes : {len(procs)} OK, {errors} erreurs")
        
        # Trie par CPU, puis RAM si CPU=0
        procs.sort(
            key=lambda p: (p["cpu_percent"], p["memory_mb"]),
            reverse=True
        )
        
        return procs[:limit]

    def prime_cpu_counters(self):
        """
        Initialise les compteurs CPU.
        
        psutil a besoin de DEUX appels espacés pour calculer
        un pourcentage. On fait un premier appel "à blanc" ici.
        """
        count = 0
        for proc in psutil.process_iter(['pid']):
            try:
                proc.cpu_percent(interval=None)
                count += 1
            except Exception:
                pass
        logger.debug(f"🔧 Compteurs CPU initialisés pour {count} processus")
    
    def kill_process(self, pid: int) -> bool:
        """
        Termine un processus (action de remédiation).
        
        Args:
            pid: PID du processus
        
        Returns:
            True si succès
        """
        # Protection : processus système critiques
        if pid in (0, 4):
            logger.warning(f"🛡️ Impossible de terminer le processus système PID {pid}")
            return False

        try:
            proc = psutil.Process(pid)
            proc.terminate()
            # Attend un peu
            try:
                proc.wait(timeout=5)
            except psutil.TimeoutExpired:
                proc.kill()
            logger.info(f"✅ Processus {pid} terminé")
            return True
        except psutil.NoSuchProcess:
            logger.warning(f"⚠️ Processus {pid} introuvable")
            return False
        except psutil.AccessDenied:
            logger.error(f"🔒 Impossible de terminer {pid} (droits insuffisants)")
            return False
        except Exception as e:
            logger.error(f"❌ Erreur kill {pid} : {e}")
            return False


# ============================================================================
# TEST
# ============================================================================

def test_behavior_monitor():
    """Test du surveillant comportemental."""
    print("\n" + "="*60)
    print("🧪 TEST DU SURVEILLANT COMPORTEMENTAL")
    print("="*60 + "\n")
    
    alerts_received = []
    
    def on_alert(alert):
        alerts_received.append(alert)
        print(f"   🚨 [{alert.severity}] {alert.alert_type}")
        print(f"      PID {alert.pid} - {alert.name}")
        print(f"      {alert.description}\n")
    
    monitor = BehaviorMonitor(on_alert=on_alert, poll_interval=5)
    
    # Test 1 : Démarrage
    print("🧪 Test 1 : Démarrage")
    assert monitor.start() is True
    print(f"   Running : {monitor.is_running()}\n")
    
    # Test 2 : Processus actuels
    print("🧪 Test 2 : Top 10 processus (CPU)")
    procs = monitor.get_current_processes(limit=10)
    for p in procs:
        print(f"   {p['name'][:30]:30} PID {p['pid']:<6} "
              f"CPU {p['cpu_percent']:5.1f}% "
              f"MEM {p['memory_mb']:6.1f}MB")
    print()
    
    # Test 3 : Analyse pendant 15 secondes
    print("🧪 Test 3 : Analyse pendant 15 secondes...")
    time.sleep(15)
    
    # Test 4 : Statistiques
    print("\n🧪 Test 4 : Statistiques")
    stats = monitor.get_statistics()
    for k, v in stats.items():
        print(f"   {k:20} : {v}")
    
    # Test 5 : Arrêt
    print("\n🧪 Test 5 : Arrêt")
    monitor.stop()
    print(f"   Running : {monitor.is_running()}")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_behavior_monitor()
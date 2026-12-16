"""
Surveillance des événements Sysmon pour MageniAntivirus.

Utilise EvtSubscribe pour recevoir les nouveaux événements
du journal Microsoft-Windows-Sysmon/Operational.
"""
import os
import time
from collections import deque
from dataclasses import dataclass, field
import threading
import xml.etree.ElementTree as ET
from typing import Optional, Callable, Dict, Any, List

from mageni_core.utils.logger import get_logger

logger = get_logger()

# ============================================================
# IMPORT PYWIN32
# ============================================================

EVTLOG_AVAILABLE = False

win32evtlog = None
pywintypes = None

try:
    import win32evtlog
    import pywintypes

    EVTLOG_AVAILABLE = True

    logger.info("[SYSMON] pywin32 importé correctement")

except ImportError as e:
    logger.exception(f"[SYSMON] Impossible d'importer pywin32 : {e}")


# ============================================================
# CONSTANTES
# ============================================================

SYSMON_LOG = "Microsoft-Windows-Sysmon/Operational"

@dataclass
class CorrelationEvent:
    """Un événement suspect dans la fenêtre de corrélation."""
    timestamp: float
    rule_id: int
    description: str
    severity: str
    weight: int
    process_id: int
    process_name: str
    data: dict


@dataclass
class CorrelationWindow:
    """Fenêtre de corrélation pour un processus."""
    process_key: str
    events: deque = field(default_factory=deque)
    total_score: int = 0
    last_alert_time: float = 0.0

# ============================================================
# RÈGLES DE DÉTECTION
# ============================================================

SUSPICIOUS_PATTERNS = [

    # Event ID 1 : Process Create

    (
        1,
        lambda data: (
            "powershell.exe" in data.get("Image", "").lower()
            and (
                "-enc" in data.get("CommandLine", "").lower()
                or "-encodedcommand" in data.get("CommandLine", "").lower()
            )
        ),
        "HIGH",
        "PowerShell avec commande encodée"
    ),

    (
        1,
        lambda data: (
            "powershell.exe" in data.get("Image", "").lower()
            and (
                "-windowstyle hidden" in data.get("CommandLine", "").lower()
                or "-w hidden" in data.get("CommandLine", "").lower()
            )
        ),
        "MEDIUM",
        "PowerShell en mode caché"
    ),

    (
        1,
        lambda data: (
            "certutil.exe" in data.get("Image", "").lower()
            and "-urlcache" in data.get("CommandLine", "").lower()
        ),
        "HIGH",
        "certutil utilisé pour télécharger un fichier"
    ),

    (
        1,
        lambda data: (
            "rundll32.exe" in data.get("Image", "").lower()
            and "javascript:" in data.get("CommandLine", "").lower()
        ),
        "CRITICAL",
        "rundll32 avec JavaScript"
    ),

    (
        1,
        lambda data: (
            "mshta.exe" in data.get("Image", "").lower()
            and (
                "http://" in data.get("CommandLine", "").lower()
                or "https://" in data.get("CommandLine", "").lower()
            )
        ),
        "HIGH",
        "mshta utilisé pour exécuter du contenu distant"
    ),

    # Event ID 11 : File Create

    (
        11,
        lambda data: (
            ".exe" in data.get("TargetFilename", "").lower()
            and "\\temp\\" in data.get("TargetFilename", "").lower()
        ),
        "MEDIUM",
        "Exécutable créé dans le dossier Temp"
    ),

    (
        11,
        lambda data: (
            ".ps1" in data.get("TargetFilename", "").lower()
            and "\\startup\\" in data.get("TargetFilename", "").lower()
        ),
        "HIGH",
        "Script PowerShell créé dans le dossier Startup"
    ),

        # Event ID 1 : Process Create (suite)

    (1, lambda data: (
        'svchost.exe' in data.get('Image', '').lower() and
        '\\windows\\system32' not in data.get('Image', '').lower() and
        '\\windows\\syswow64' not in data.get('Image', '').lower()
    ), "CRITICAL", "svchost.exe lancé hors de System32 (usurpation)"),

    (1, lambda data: (
        'lsass.exe' in data.get('Image', '').lower() and
        '\\windows\\system32' not in data.get('Image', '').lower()
    ), "CRITICAL", "lsass.exe lancé hors de System32 (usurpation)"),

    (1, lambda data: (
        'reg.exe' in data.get('Image', '').lower() and
        ('add' in data.get('CommandLine', '').lower() and
        ('run' in data.get('CommandLine', '').lower() or
        'runonce' in data.get('CommandLine', '').lower()))
    ), "HIGH", "Modification du registre pour auto-exécution (Run/RunOnce)"),

    (1, lambda data: (
        'schtasks.exe' in data.get('Image', '').lower() and
        '/create' in data.get('CommandLine', '').lower()
    ), "HIGH", "Création d'une tâche planifiée (persistence)"),

    # Event ID 11 : File Create (suite)

    (11, lambda data: (
        data.get('TargetFilename', '').lower().count('.') >= 2 and
        ('.pdf.exe' in data.get('TargetFilename', '').lower() or
        '.jpg.exe' in data.get('TargetFilename', '').lower() or
        '.doc.exe' in data.get('TargetFilename', '').lower() or
        '.txt.exe' in data.get('TargetFilename', '').lower())
    ), "HIGH", "Fichier avec double extension (ex: .pdf.exe)"),

    (11, lambda data: (
        'svchost.exe' in data.get('TargetFilename', '').lower() and
        '\\windows\\system32' not in data.get('TargetFilename', '').lower()
    ), "CRITICAL", "svchost.exe créé hors de System32"),

    (11, lambda data: (
        '.exe' in data.get('TargetFilename', '').lower() and
        ('\\startup\\' in data.get('TargetFilename', '').lower() or
        '\\appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup' in data.get('TargetFilename', '').lower())
    ), "HIGH", "Exécutable créé dans le dossier Startup"),

    # Event ID 13 : Registry Set Value (persistence)

    (13, lambda data: (
        'run' in data.get('TargetObject', '').lower() and
        'currentversion' in data.get('TargetObject', '').lower() and
        # Exclut les navigateurs et logiciels légitimes connus
        'msedge' not in data.get('Image', '').lower() and
        'chrome' not in data.get('Image', '').lower() and
        'firefox' not in data.get('Image', '').lower() and
        'teams' not in data.get('Image', '').lower() and
        'discord' not in data.get('Image', '').lower() and
        'onedrive' not in data.get('Image', '').lower() and
        # Exclut les programmes d'installation
        'msiexec' not in data.get('Image', '').lower() and
        'setup' not in data.get('Image', '').lower()
    ), "HIGH", "Modification d'une clé de registre Run (persistence)"),
]

# ============================================================
# CORRÉLATION STRUCTURELLE (parent-enfant)
# ============================================================

# Durée de vie d'une relation parent-enfant (secondes)
# Au-delà, on considère que le processus est terminé
PROCESS_TREE_TTL = 300

# Taille max de l'arbre (évite les fuites mémoire)
MAX_PROCESS_TREE_SIZE = 1000
# Fenêtre de corrélation (secondes)
CORRELATION_WINDOW = 60

# Seuils de score
CORRELATION_THRESHOLD_CRITICAL = 80
CORRELATION_THRESHOLD_HIGH = 50
CORRELATION_THRESHOLD_MEDIUM = 30

# Anti-spam : pas plus d'une alerte corrélée toutes les 60s par processus
CORRELATION_ALERT_COOLDOWN = 60

# Poids des règles (indexé par description de la règle)
RULE_WEIGHTS = {
    "PowerShell avec commande encodée": 30,
    "PowerShell en mode caché": 20,
    "certutil utilisé pour télécharger un fichier": 30,
    "rundll32 avec JavaScript": 40,
    "mshta utilisé pour exécuter du contenu distant": 30,
    "Exécutable créé dans le dossier Temp": 20,
    "Script PowerShell créé dans le dossier Startup": 30,
    "svchost.exe lancé hors de System32 (usurpation)": 40,
    "lsass.exe lancé hors de System32 (usurpation)": 40,
    "Modification du registre pour auto-exécution (Run/RunOnce)": 30,
    "Création d'une tâche planifiée (persistence)": 30,
    "Fichier avec double extension (ex: .pdf.exe)": 25,
    "svchost.exe créé hors de System32": 40,
    "Exécutable créé dans le dossier Startup": 30,
    "Modification d'une clé de registre Run (persistence)": 30,
}

@dataclass
class ProcessNode:
    """Nœud dans l'arbre des processus."""
    pid: int
    parent_pid: int
    process_name: str
    created_at: float
    children: List[int] = field(default_factory=list)


# ============================================================
# SURVEILLANT SYSMON
# ============================================================

class SysmonMonitor:

    def __init__(
        self,
        on_alert: Optional[Callable[[str, str, Dict], None]] = None, on_correlated_alert=None
    ):

        self.on_alert = on_alert
        self.on_correlated_alert = on_correlated_alert

        self._running = False
        self._thread = None

        self._stop_event = threading.Event()
        self._startup_event = threading.Event()

        self._startup_error = None
        self._subscription = None

        self._total_events = 0
        self._total_alerts = 0
        self._total_correlated_alerts = 0

        # === NOUVEAU : arbre des processus ===
        self._process_tree: Dict[int, ProcessNode] = {}  # pid → ProcessNode
        self._process_tree_lock = threading.Lock()

        self._lock = threading.Lock()

        # === : fenêtres de corrélation ===
        self._correlation_windows: Dict[str, CorrelationWindow] = {}

    # ========================================================
    # PARSING XML
    # ========================================================

    def _parse_event(self, xml_string: str) -> Dict[str, Any]:

        try:

            root = ET.fromstring(xml_string)

            data = {}

            for elem in root.iter():

                if elem.tag.endswith("EventID"):
                    data["EventID"] = elem.text or ""

                elif elem.tag.endswith("Data") and "Name" in elem.attrib:

                    name = elem.attrib["Name"]

                    data[name] = elem.text or ""

            return data

        except Exception:

            logger.exception("[SYSMON] Erreur parsing XML")

            return {}

    # ========================================================
    # DÉTECTION
    # ========================================================

    def _check_patterns(
        self,
        event_id: int,
        data: Dict[str, Any]
    ) -> List[tuple]:

        alerts = []

        for rule_id, condition, severity, description in SUSPICIOUS_PATTERNS:

            if rule_id != event_id:
                continue

            try:

                if condition(data):

                    alerts.append(
                        (severity, description, data)
                    )

            except Exception:

                logger.exception(
                    f"[SYSMON] Erreur règle {rule_id}"
                )

        return alerts

    # ========================================================
    # ARBRE DES PROCESSUS
    # ========================================================

    def _register_process(self, data: Dict[str, Any]):
        """Enregistre un processus dans l'arbre (parent-enfant)."""
        try:
            pid = int(data.get("ProcessId", 0))
            parent_pid = int(data.get("ParentProcessId", 0))
        except (ValueError, TypeError):
            return

        if pid == 0:
            return

        process_name = self._get_process_name(data)
        now = time.time()

        with self._process_tree_lock:
            # Crée le nœud si absent
            if pid not in self._process_tree:
                node = ProcessNode(
                    pid=pid,
                    parent_pid=parent_pid,
                    process_name=process_name,
                    created_at=now,
                )
                self._process_tree[pid] = node

                # Ajoute l'enfant au parent s'il existe
                if parent_pid and parent_pid in self._process_tree:
                    self._process_tree[parent_pid].children.append(pid)

            # Limite la taille de l'arbre
            if len(self._process_tree) > MAX_PROCESS_TREE_SIZE:
                self._cleanup_process_tree()

    def _find_root_pid(self, pid: int) -> int:
        """
        Remonte la chaîne des parents pour trouver la racine.
        
        Returns:
            PID de la racine (ou pid si pas de parent connu)
        """
        with self._process_tree_lock:
            visited = set()
            current = pid
            
            while current and current in self._process_tree:
                if current in visited:
                    break  # Cycle (ne devrait pas arriver)
                visited.add(current)
                
                node = self._process_tree[current]
                if node.parent_pid and node.parent_pid in self._process_tree:
                    current = node.parent_pid
                else:
                    break
            
            return current if current else pid

    def _get_process_chain(self, pid: int) -> List[str]:
        """
        Retourne la chaîne des noms de processus (racine → pid).
        
        Returns:
            Liste de noms, ex: ["powershell.exe", "reg.exe"]
        """
        chain = []
        with self._process_tree_lock:
            visited = set()
            current = pid
            
            while current and current in self._process_tree:
                if current in visited:
                    break
                visited.add(current)
                
                node = self._process_tree[current]
                chain.insert(0, node.process_name)
                
                if node.parent_pid and node.parent_pid in self._process_tree:
                    current = node.parent_pid
                else:
                    break
        
        return chain

    def _cleanup_process_tree(self):
        """Nettoie les processus trop anciens de l'arbre."""
        now = time.time()
        with self._process_tree_lock:
            to_delete = [
                pid for pid, node in self._process_tree.items()
                if now - node.created_at > PROCESS_TREE_TTL
            ]
            for pid in to_delete:
                node = self._process_tree.pop(pid, None)
                # Retire des enfants du parent
                if node and node.parent_pid in self._process_tree:
                    parent = self._process_tree[node.parent_pid]
                    if pid in parent.children:
                        parent.children.remove(pid)

    # ========================================================
    # CORRÉLATION
    # ========================================================

    def _get_process_key(self, data: Dict[str, Any]) -> str:
        """Retourne une clé de groupement pour le processus."""
        pid = data.get("ProcessId", "0")
        name = data.get("Image", "")
        if name:
            # Extrait le nom du fichier
            name = os.path.basename(name).lower()
            return f"{name}:{pid}"
        return f"pid:{pid}"

    def _get_process_name(self, data: Dict[str, Any]) -> str:
        """Retourne le nom du processus."""
        name = data.get("Image", "")
        if name:
            return os.path.basename(name)
        return "unknown"

    def _add_to_correlation(self, event_id: int, data: Dict[str, Any],
                            description: str, severity: str) -> Optional[dict]:
        """
        Ajoute un événement à la fenêtre de corrélation STRUCTURELLE.
        
        Les événements sont regroupés par RACINE de l'arbre des processus.
        
        Returns:
            Dictionnaire d'alerte corrélée si le seuil est dépassé, sinon None
        """
        now = time.time()
        process_name = self._get_process_name(data)
        process_id = int(data.get("ProcessId", 0))
        weight = RULE_WEIGHTS.get(description, 20)

        # Enregistre le processus dans l'arbre
        self._register_process(data)

        # Trouve la racine de l'arbre
        root_pid = self._find_root_pid(process_id)
        window_key = f"root:{root_pid}"

        with self._lock:
            # Récupère ou crée la fenêtre pour cette racine
            window = self._correlation_windows.get(window_key)
            if window is None:
                window = CorrelationWindow(process_key=window_key)
                self._correlation_windows[window_key] = window

            # Ajoute l'événement
            event = CorrelationEvent(
                timestamp=now,
                rule_id=event_id,
                description=description,
                severity=severity,
                weight=weight,
                process_id=process_id,
                process_name=process_name,
                data=data,
            )
            window.events.append(event)

            # Nettoie les événements hors fenêtre
            cutoff = now - CORRELATION_WINDOW
            while window.events and window.events[0].timestamp < cutoff:
                window.events.popleft()

            # Recalcule le score
            window.total_score = sum(e.weight for e in window.events)

            # Vérifie le seuil
            if window.total_score >= CORRELATION_THRESHOLD_CRITICAL:
                # Anti-spam
                if now - window.last_alert_time < CORRELATION_ALERT_COOLDOWN:
                    return None

                window.last_alert_time = now
                self._total_correlated_alerts += 1

                # Construit l'alerte corrélée
                rules_list = [
                    {
                        "description": e.description,
                        "weight": e.weight,
                        "process_name": e.process_name,
                        "process_id": e.process_id,
                    }
                    for e in window.events
                ]

                # Trouve le processus principal (racine)
                main_process = "unknown"
                if root_pid in self._process_tree:
                    main_process = self._process_tree[root_pid].process_name

                # Construit la chaîne d'attaque
                process_chain = self._get_process_chain(process_id)

                alert = {
                    "process_key": window_key,
                    "process_name": main_process,
                    "process_id": root_pid,
                    "total_score": window.total_score,
                    "events_count": len(window.events),
                    "rules": rules_list,
                    "window_seconds": CORRELATION_WINDOW,
                    "process_chain": process_chain,
                }

                # Reset la fenêtre
                window.events.clear()
                window.total_score = 0

                return alert

        return None

    def _cleanup_old_windows(self):
        """Nettoie les fenêtres vides ou trop anciennes."""
        now = time.time()
        with self._lock:
            to_delete = []
            for key, window in self._correlation_windows.items():
                if not window.events:
                    to_delete.append(key)
                elif now - window.events[-1].timestamp > CORRELATION_WINDOW * 2:
                    to_delete.append(key)
            for key in to_delete:
                del self._correlation_windows[key]

    # ========================================================
    # TRAITEMENT ÉVÉNEMENT
    # ========================================================

    def _handle_event(self, event):

        try:

            # Un événement Windows est un handle.
            # On doit le convertir en XML.

            xml_string = win32evtlog.EvtRender(
                event,
                win32evtlog.EvtRenderEventXml
            )

            data = self._parse_event(xml_string)

            if not data:
                return

            try:
                event_id = int(data.get("EventID", 0))
            except (ValueError, TypeError):
                return

            with self._lock:
                self._total_events += 1

            logger.debug(
                f"[SYSMON] Événement reçu : ID={event_id}"
            )

            alerts = self._check_patterns(event_id, data)

            for severity, description, event_data in alerts:

                with self._lock:
                    self._total_alerts += 1

                logger.warning(
                    f"[SYSMON] ALERTE : {description} [{severity}]"
                )

                # === NOUVEAU : corrélation ===
                correlated = self._add_to_correlation(
                    event_id, event_data, description, severity
                )
                if correlated:
                    self._handle_correlated_alert(correlated)

                # Callback alerte individuelle
                if self.on_alert:

                    try:

                        self.on_alert(
                            severity,
                            description,
                            event_data
                        )

                    except Exception:

                        logger.exception(
                            "[SYSMON] Erreur callback alerte"
                        )

        except Exception:

            logger.exception(
                "[SYSMON] Erreur traitement événement"
            )

    def _handle_correlated_alert(self, alert: dict):
        """Traite une alerte corrélée."""
        rules_str = " + ".join(
            f"{r['description']} (+{r['weight']})"
            for r in alert["rules"][:5]
        )
        processes = set(
            f"{r['process_name']} (PID {r['process_id']})"
            for r in alert["rules"]
        )
        processes_str = ", ".join(list(processes)[:5])
        
        chain = alert.get("process_chain", [])
        chain_str = " → ".join(chain) if chain else "N/A"

        message = (
            f"Chaîne d'attaque détectée : score {alert['total_score']} "
            f"en {alert['window_seconds']}s\n"
            f"Racine : {alert['process_name']} (PID {alert['process_id']})\n"
            f"Chaîne : {chain_str}\n"
            f"Processus impliqués : {processes_str}\n"
            f"Règles : {rules_str}"
        )

        logger.critical(f"[SYSMON] 🚨 ALERTE CORRÉLÉE : {message}")

        if self.on_correlated_alert:
            try:
                self.on_correlated_alert(alert)
            except Exception:
                logger.exception("[SYSMON] Erreur callback alerte corrélée")
                
    # ========================================================
    # CALLBACK EVT SUBSCRIBE
    # ========================================================

    def _subscription_callback(self, action, context, event):

        try:

            if action == win32evtlog.EvtSubscribeActionError:

                logger.error(
                    f"[SYSMON] Erreur abonnement Windows : {event}"
                )

                return 0

            if action == win32evtlog.EvtSubscribeActionDeliver:

                # Le handle événement est valide pendant ce callback.
                # On le traite immédiatement.

                self._handle_event(event)

                return 0

            logger.warning(
                f"[SYSMON] Action de callback inconnue : {action}"
            )

        except Exception:

            logger.exception(
                "[SYSMON] Exception dans le callback"
            )

        return 0

    # ========================================================
    # BOUCLE PRINCIPALE
    # ========================================================

    def _run_loop(self):

        logger.warning(
            f"[SYSMON] Initialisation abonnement : {SYSMON_LOG}"
        )

        try:

            # Abonnement aux nouveaux événements.
            # Mode PUSH : les événements sont transmis au callback.

            self._subscription = win32evtlog.EvtSubscribe(
                ChannelPath=SYSMON_LOG,
                Flags=win32evtlog.EvtSubscribeToFutureEvents,
                Callback=self._subscription_callback,
                Context=None,
                Query="*"
            )

            logger.warning(
                "[SYSMON] Abonnement Windows créé avec succès"
            )

            self._startup_event.set()

            # Le thread reste actif jusqu'à la demande d'arrêt.

            while not self._stop_event.wait(1):
                # Nettoyage périodique des fenêtres
                try:
                    self._cleanup_old_windows()
                    self._cleanup_process_tree()
                except Exception:

                    pass

        except Exception as e:

            self._startup_error = e

            logger.exception(
                f"[SYSMON] Erreur abonnement : {e}"
            )

            self._startup_event.set()

        finally:

            if self._subscription:

                try:

                    self._subscription.Close()

                    logger.info(
                        "[SYSMON] Abonnement Windows fermé"
                    )

                except Exception:

                    logger.exception(
                        "[SYSMON] Erreur fermeture abonnement"
                    )

                self._subscription = None

            self._running = False

            logger.warning(
                "[SYSMON] Surveillance terminée"
            )

    # ========================================================
    # DÉMARRAGE
    # ========================================================

    def start(self) -> bool:

        logger.warning("[SYSMON] Demande de démarrage")

        if not EVTLOG_AVAILABLE:

            logger.error(
                "[SYSMON] pywin32 indisponible"
            )

            return False

        if self._running:

            logger.warning(
                "[SYSMON] Surveillance déjà démarrée"
            )

            return False

        self._stop_event.clear()
        self._startup_event.clear()

        self._startup_error = None

        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="MageniSysmonMonitor"
        )

        self._thread.start()

        # Attend la confirmation de création de l'abonnement.

        if not self._startup_event.wait(timeout=15):

            logger.error(
                "[SYSMON] Délai dépassé pendant le démarrage"
            )

            self._stop_event.set()

            return False

        if self._startup_error:

            logger.error(
                f"[SYSMON] Démarrage échoué : {self._startup_error}"
            )

            return False

        if not self._thread.is_alive():

            logger.error(
                "[SYSMON] Le thread s'est arrêté prématurément"
            )

            return False

        self._running = True

        logger.warning(
            "[SYSMON] Surveillance réellement démarrée"
        )

        return True

    # ========================================================
    # ARRÊT
    # ========================================================

    def stop(self):

        if not self._thread:

            return

        logger.warning(
            "[SYSMON] Demande d'arrêt"
        )

        self._stop_event.set()

        if self._thread.is_alive():

            self._thread.join(timeout=10)

        if self._thread.is_alive():

            logger.error(
                "[SYSMON] Le thread ne s'est pas arrêté dans le délai prévu"
            )

        self._running = False

        logger.info(
            "[SYSMON] Arrêt terminé"
        )

    # ========================================================
    # ÉTAT
    # ========================================================

    def is_running(self) -> bool:

        return (
            self._running
            and self._thread is not None
            and self._thread.is_alive()
        )

    def get_statistics(self) -> dict:

        with self._lock:

            return {
                "is_running": self.is_running(),
                "total_events": self._total_events,
                "total_alerts": self._total_alerts,
                "total_correlated_alerts": self._total_correlated_alerts,
                "active_windows": len(self._correlation_windows),
            }


# ============================================================
# TEST CONSOLE
# ============================================================

def test_sysmon_monitor():

    print("=" * 60)
    print("TEST SYSMON MAGENIANTIVIRUS")
    print("=" * 60)

    monitor = SysmonMonitor()

    if not monitor.start():

        print("Échec démarrage Sysmon")
        return

    print("Surveillance active pendant 30 secondes")

    try:

        import time

        time.sleep(30)

        print(
            "Statistiques :",
            monitor.get_statistics()
        )

    finally:

        monitor.stop()

    print("Test terminé")


if __name__ == "__main__":

    test_sysmon_monitor()
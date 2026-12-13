"""
Surveillance des événements Sysmon pour MageniAntivirus.

Utilise EvtSubscribe pour recevoir les nouveaux événements
du journal Microsoft-Windows-Sysmon/Operational.
"""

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
# SURVEILLANT SYSMON
# ============================================================

class SysmonMonitor:

    def __init__(
        self,
        on_alert: Optional[Callable[[str, str, Dict], None]] = None
    ):

        self.on_alert = on_alert

        self._running = False
        self._thread = None

        self._stop_event = threading.Event()
        self._startup_event = threading.Event()

        self._startup_error = None
        self._subscription = None

        self._total_events = 0
        self._total_alerts = 0

        self._lock = threading.Lock()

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
                "total_alerts": self._total_alerts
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
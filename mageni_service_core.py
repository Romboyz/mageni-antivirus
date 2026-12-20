"""
Cœur logique du service Mageni Antivirus.
"""

import os
import sys
import time

from typing import Dict, Any

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from mageni_core.utils.logger import get_logger
from mageni_core.engine.scanner import Scanner
from mageni_core.engine.threat_analyzer import Verdict
from mageni_core.protection.quarantine import QuarantineManager
from mageni_core.protection.remover import SecureRemover
from mageni_core.management.database import Database
from mageni_core.monitoring.sysmon_monitor import SysmonMonitor
from mageni_core.protection.auto_actions import AutoActions

logger = get_logger()


class ServiceCore:

    def __init__(self):

        logger.info("[SERVICE] Initialisation ServiceCore")

        self.scanner = Scanner()
        self.scanner.initialize()

        self.quarantine = QuarantineManager()
        self.remover = SecureRemover()
        self.db = Database()

        self.sysmon_monitor = None

        logger.info("[SERVICE] ServiceCore prêt")

    # ========================================================
    # COMMANDES
    # ========================================================

    def handle_command(self, command: Dict[str, Any]) -> Dict[str, Any]:

        action = command.get("action", "")
        params = command.get("params", {})

        # === VALIDATION STRICTE ===
        VALID_ACTIONS = {
            "SCAN_FILE", "SCAN_DIRECTORY", "QUARANTINE",
            "DELETE_SECURE", "GET_STATUS", "PING"
        }

        if action not in VALID_ACTIONS:
            logger.warning(f"⛔ Action refusée : {action}")
            return {"status": "error", "error": "Action non autorisée"}

        # Valide les chemins (évite les répertoires système)
        filepath = params.get("filepath", "")
        if filepath:
            forbidden = [
                "c:\\windows\\system32",
                "c:\\windows\\syswow64",
                "c:\\windows\\winsxs",
            ]
            filepath_lower = filepath.lower()
            for forbidden_path in forbidden:
                if filepath_lower.startswith(forbidden_path):
                    logger.warning(f"⛔ Chemin interdit : {filepath}")
                    return {"status": "error", "error": "Chemin non autorisé"}

        logger.info(f"📨 Commande reçue : {action}")

        try:

            if action == "SCAN_FILE":
                return self._scan_file(params)

            elif action == "SCAN_DIRECTORY":
                return self._scan_directory(params)

            elif action == "QUARANTINE":
                return self._quarantine(params)

            elif action == "DELETE_SECURE":
                return self._delete_secure(params)

            elif action == "GET_STATUS":
                return self._get_status()

            elif action == "PING":
                return {"status": "ok", "data": "pong"}

            else:
                return {
                    "status": "error",
                    "error": f"Action inconnue : {action}"
                }

        except Exception as e:

            logger.exception(
                f"Erreur traitement commande {action}"
            )

            return {
                "status": "error",
                "error": str(e)
            }

    # ========================================================
    # SCAN FICHIER
    # ========================================================

    def _scan_file(self, params):

        filepath = params.get("filepath")

        if not filepath:
            return {
                "status": "error",
                "error": "filepath manquant"
            }

        result = self.scanner.scan_file(filepath)

        return {
            "status": "ok",
            "data": {
                "filepath": result.filepath,
                "verdict": result.verdict.value,
                "score": result.score,
                "threats": [
                    {
                        "name": t.malware_name,
                        "level": t.threat_level
                    }
                    for t in result.threats
                ]
            }
        }

    # ========================================================
    # SCAN DOSSIER
    # ========================================================

    def _scan_directory(self, params):

        path = params.get("path")

        if not path:
            return {
                "status": "error",
                "error": "path manquant"
            }

        results = self.scanner.custom_scan(path)

        threats = [
            r for r in results
            if r.verdict != Verdict.CLEAN
        ]

        return {
            "status": "ok",
            "data": {
                "path": path,
                "total_threats": len(threats),
                "threats": [
                    {
                        "filepath": t.filepath,
                        "verdict": t.verdict.value
                    }
                    for t in threats[:20]
                ]
            }
        }

    # ========================================================
    # QUARANTAINE
    # ========================================================

    def _quarantine(self, params):

        filepath = params.get("filepath")

        malware_name = params.get(
            "malware_name",
            "Unknown"
        )

        threat_level = params.get(
            "threat_level",
            "HIGH"
        )

        if not filepath:
            return {
                "status": "error",
                "error": "filepath manquant"
            }

        from mageni_core.engine.signature_detector import ThreatInfo

        threat = ThreatInfo(
            hash_value="service",
            malware_name=malware_name,
            threat_level=threat_level,
            description="Détecté via service",
            filepath=filepath
        )

        qid = self.quarantine.quarantine_file(
            filepath,
            threat
        )

        if qid:

            return {
                "status": "ok",
                "data": {
                    "quarantine_id": qid
                }
            }

        return {
            "status": "error",
            "error": "Échec de la quarantaine"
        }

    # ========================================================
    # SUPPRESSION SÉCURISÉE
    # ========================================================

    def _delete_secure(self, params):

        filepath = params.get("filepath")

        method = params.get(
            "method",
            "SECURE"
        )

        if not filepath:
            return {
                "status": "error",
                "error": "filepath manquant"
            }

        ok, msg = self.remover.remove(
            filepath,
            method
        )

        return {
            "status": "ok" if ok else "error",
            "data": msg
        }

    # ========================================================
    # ÉTAT
    # ========================================================

    def _get_status(self):

        return {
            "status": "ok",
            "data": {
                "scanner_ready": self.scanner.is_ready,
                "quarantine_count": self.quarantine.get_statistics()["active"],
                "uptime": time.time(),
                "sysmon_running": (
                    self.sysmon_monitor.is_running()
                    if self.sysmon_monitor
                    else False
                )
            }
        }

    # ========================================================
    # CALLBACK SYSMON
    # ========================================================

    def _on_sysmon_alert(self, severity, description, data):
        """
        Appelé quand Sysmon détecte un événement suspect.
        
        Enregistre l'alerte dans la DB ET déclenche l'auto-quarantaine
        si la sévérité est HIGH ou CRITICAL.
        """
        try:
            # Extrait le PID et la cible
            try:
                pid = int(data.get("ProcessId", 0))
            except (ValueError, TypeError):
                pid = 0

            # Pour l'auto-quarantaine, on veut le FICHIER créé (TargetFilename),
            # pas le processus (Image)
            filepath_for_quarantine = data.get("TargetFilename", "")
            target = data.get("Image", filepath_for_quarantine)

            # 1. Enregistre l'alerte dans la DB
            self.db.add_alert(
                alert_type="SYSMON_DETECTION",
                severity=severity,
                source="sysmon",
                target=target,
                pid=pid,
                description=description
            )

            logger.warning(
                f"[SYSMON] Alerte enregistrée : {description} [{severity}]"
            )

            # 2. Auto-quarantaine si HIGH ou CRITICAL et fichier cible identifiable
            if severity in ("HIGH", "CRITICAL") and filepath_for_quarantine:
                self._try_auto_quarantine(filepath_for_quarantine, severity, description)

        except Exception:
            logger.exception("[SYSMON] Erreur sauvegarde alerte")


    def _try_auto_quarantine(self, filepath: str, severity: str, description: str):
        """
        Tente une auto-quarantaine depuis le service Sysmon.
        
        Args:
            filepath: Chemin du fichier à mettre en quarantaine
            severity: HIGH ou CRITICAL
            description: Description de l'alerte
        """
        import os

        # Vérifie que le fichier existe et est un vrai fichier (pas un dossier)
        if not os.path.isfile(filepath):
            logger.debug(f"[SYSMON] Auto-quarantaine ignorée : fichier introuvable {filepath}")
            return

        try:
            actions = AutoActions()

            # Vérifie la politique (whitelist, mode, etc.)
            if not actions.should_auto_quarantine(severity, filepath):
                logger.info(
                    f"[SYSMON] Auto-quarantaine ignorée par politique : {filepath}"
                )
                return

            logger.warning(f"[SYSMON] 🚨 Auto-quarantaine déclenchée : {filepath}")

            # Vérifie les permissions avant
            logger.info(f"[SYSMON] Permissions lecture: {os.access(filepath, os.R_OK)}, écriture: {os.access(filepath, os.W_OK)}")

            ok, result = actions.auto_quarantine(
                filepath=filepath,
                threat_level=severity,
                threat_name="Sysmon.Detection",
                description=description
            )

            logger.info(f"[SYSMON] Résultat auto_quarantine : ok={ok}, result={result}")
            

            if ok:
                logger.info(f"[SYSMON] ✅ Auto-quarantaine réussie : {result[:8]}...")
            else:
                logger.warning(f"[SYSMON] ⚠️ Auto-quarantaine échouée : {result}")

        except Exception:
            logger.exception("[SYSMON] Erreur auto-quarantaine")

    def _on_sysmon_correlated_alert(self, alert: dict):
        """Appelé quand une alerte corrélée est détectée."""
        try:
            rules_str = ", ".join(
                r["description"] for r in alert["rules"][:3]
            )
            if len(alert["rules"]) > 3:
                rules_str += f" (+{len(alert['rules']) - 3} autres)"

            self.db.add_alert(
                alert_type="SYSMON_CORRELATED",
                severity="CRITICAL",
                source="sysmon",
                target=alert["process_name"],
                pid=alert["process_id"],
                description=(
                    f"Chaîne d'attaque (score {alert['total_score']}) : "
                    f"{rules_str}"
                )
            )
            logger.critical(
                f"[SYSMON] Alerte corrélée enregistrée : "
                f"{alert['process_name']} (score {alert['total_score']})"
            )
        except Exception:
            logger.exception("[SYSMON] Erreur sauvegarde alerte corrélée")

    # ========================================================
    # DÉMARRAGE SYSMON
    # ========================================================

    def start_sysmon(self):

        logger.warning(
            "[SYSMON] start_sysmon() appelé"
        )

        try:

            from mageni_core.monitoring.sysmon_monitor import EVTLOG_AVAILABLE

            logger.warning(
                f"[SYSMON] EVTLOG_AVAILABLE = {EVTLOG_AVAILABLE}"
            )

            if not EVTLOG_AVAILABLE:

                logger.error(
                    "[SYSMON] pywin32 indisponible"
                )

                return False

            if self.sysmon_monitor and self.sysmon_monitor.is_running():

                logger.warning(
                    "[SYSMON] Surveillance déjà active"
                )

                return True

            self.sysmon_monitor = SysmonMonitor(
                on_alert=self._on_sysmon_alert,
                on_correlated_alert=self._on_sysmon_correlated_alert
            )

            result = self.sysmon_monitor.start()

            if result:

                logger.warning(
                    "[SYSMON] Surveillance démarrée avec succès"
                )

                return True

            logger.error(
                "[SYSMON] Échec du démarrage"
            )

            self.sysmon_monitor = None

            return False

        except Exception:

            logger.exception(
                "[SYSMON] Exception pendant le démarrage"
            )

            self.sysmon_monitor = None

            return False

    # ========================================================
    # ARRÊT SYSMON
    # ========================================================

    def stop_sysmon(self):

        if self.sysmon_monitor:

            try:

                self.sysmon_monitor.stop()

                logger.info(
                    "[SYSMON] Surveillance arrêtée"
                )

            except Exception:

                logger.exception(
                    "[SYSMON] Erreur arrêt surveillance"
                )

            finally:

                self.sysmon_monitor = None


# ============================================================
# TEST CONSOLE
# ============================================================

if __name__ == "__main__":

    print("=" * 60)
    print("TEST SERVICE CORE")
    print("=" * 60)

    core = ServiceCore()

    try:

        print(core.handle_command({
            "action": "PING"
        }))

        print(core.handle_command({
            "action": "GET_STATUS"
        }))

        print("\nDémarrage Sysmon :")

        print(
            core.start_sysmon()
        )

        input("\nAppuie sur Entrée pour arrêter...")

    finally:

        core.stop_sysmon()

    print("Test terminé")
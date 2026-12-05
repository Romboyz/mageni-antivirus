"""
Cœur logique du service Mageni.

Ce module contient toutes les opérations "sensibles" qui nécessitent
des droits élevés : scan, quarantaine, suppression sécurisée.

Il est conçu pour être utilisé par :
- Le service Windows (mageni_service.py)
- Un mode console de test (si on lance ce fichier directement)

Notions :
- Séparation logique métier / infrastructure (service vs console)
- Commandes JSON pour la communication IPC
"""

import os
import sys
import json
import time
from typing import Dict, Any, Optional

# Ajoute la racine au path (pour les imports mageni_core)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from mageni_core.utils.logger import get_logger
from mageni_core.engine.scanner import Scanner
from mageni_core.engine.threat_analyzer import Verdict
from mageni_core.protection.quarantine import QuarantineManager
from mageni_core.protection.remover import SecureRemover
from mageni_core.management.database import Database

logger = get_logger()


class ServiceCore:
    """
    Cœur logique du service.

    Gère les commandes reçues via named pipe et retourne des réponses JSON.
    """

    def __init__(self):
        logger.info("🔧 Initialisation du ServiceCore...")
        self.scanner = Scanner()
        self.scanner.initialize()
        self.quarantine = QuarantineManager()
        self.remover = SecureRemover()
        self.db = Database()
        logger.info("✅ ServiceCore prêt")

    def handle_command(self, command: Dict[str, Any]) -> Dict[str, Any]:
        """
        Point d'entrée unique pour toutes les commandes.

        Args:
            command: Dictionnaire avec 'action' et 'params'

        Returns:
            Réponse JSON avec 'status' et 'data'/'error'
        """
        action = command.get("action", "")
        params = command.get("params", {})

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
                return {"status": "error", "error": f"Action inconnue : {action}"}
        except Exception as e:
            logger.exception(f"Erreur traitement commande {action}")
            return {"status": "error", "error": str(e)}

    # ========================================================================
    # COMMANDES
    # ========================================================================

    def _scan_file(self, params: Dict) -> Dict:
        """Scanne un fichier et retourne le résultat."""
        filepath = params.get("filepath")
        if not filepath:
            return {"status": "error", "error": "filepath manquant"}

        result = self.scanner.scan_file(filepath)
        return {
            "status": "ok",
            "data": {
                "filepath": result.filepath,
                "verdict": result.verdict.value,
                "score": result.score,
                "threats": [
                    {"name": t.malware_name, "level": t.threat_level}
                    for t in result.threats
                ]
            }
        }

    def _scan_directory(self, params: Dict) -> Dict:
        """Scanne un dossier (retourne juste le résumé)."""
        path = params.get("path")
        if not path:
            return {"status": "error", "error": "path manquant"}

        results = self.scanner.custom_scan(path)
        threats = [r for r in results if r.verdict != Verdict.CLEAN]
        return {
            "status": "ok",
            "data": {
                "path": path,
                "total_threats": len(threats),
                "threats": [
                    {"filepath": t.filepath, "verdict": t.verdict.value}
                    for t in threats[:20]  # Limite à 20 pour la réponse
                ]
            }
        }

    def _quarantine(self, params: Dict) -> Dict:
        """Met un fichier en quarantaine."""
        filepath = params.get("filepath")
        malware_name = params.get("malware_name", "Unknown")
        threat_level = params.get("threat_level", "HIGH")

        if not filepath:
            return {"status": "error", "error": "filepath manquant"}

        # Crée un ThreatInfo simplifié
        from mageni_core.engine.signature_detector import ThreatInfo
        threat = ThreatInfo(
            hash_value="service",
            malware_name=malware_name,
            threat_level=threat_level,
            description="Détecté via service",
            filepath=filepath
        )

        qid = self.quarantine.quarantine_file(filepath, threat)
        if qid:
            return {"status": "ok", "data": {"quarantine_id": qid}}
        return {"status": "error", "error": "Échec de la quarantaine"}

    def _delete_secure(self, params: Dict) -> Dict:
        """Supprime un fichier de façon sécurisée."""
        filepath = params.get("filepath")
        method = params.get("method", "SECURE")

        if not filepath:
            return {"status": "error", "error": "filepath manquant"}

        ok, msg = self.remover.remove(filepath, method)
        return {"status": "ok" if ok else "error", "data": msg}

    def _get_status(self) -> Dict:
        """Retourne l'état du service."""
        return {
            "status": "ok",
            "data": {
                "scanner_ready": self.scanner.is_ready,
                "quarantine_count": self.quarantine.get_statistics()["active"],
                "uptime": time.time()
            }
        }


# ============================================================================
# MODE CONSOLE (pour tester sans installer le service)
# ============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("🧪 MODE CONSOLE - ServiceCore")
    print("=" * 60)

    core = ServiceCore()

    # Test : PING
    print("\nTest PING :")
    resp = core.handle_command({"action": "PING"})
    print(f"  {resp}")

    # Test : GET_STATUS
    print("\nTest GET_STATUS :")
    resp = core.handle_command({"action": "GET_STATUS"})
    print(f"  {resp}")

    # Test : SCAN_FILE (sur un fichier de test)
    test_file = os.path.join(BASE_DIR, "test_service.txt")
    with open(test_file, "w") as f:
        f.write("fichier de test pour le service")

    print(f"\nTest SCAN_FILE ({test_file}) :")
    resp = core.handle_command({
        "action": "SCAN_FILE",
        "params": {"filepath": test_file}
    })
    print(f"  {resp}")

    os.remove(test_file)
    print("\n✅ Tests console terminés")
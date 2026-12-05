"""
Client Named Pipe pour Mageni GUI.

Permet à l'interface graphique de communiquer avec le service
sans avoir besoin de droits administrateur.

Notions :
- win32file (pywin32) pour la connexion au pipe
- Gestion des timeouts et reconnexions
- JSON pour la sérialisation
"""

import os
import sys
import json
import time
from typing import Optional, Dict, Any

try:
    import win32file
    import win32pipe
    import pywintypes
    PYWIN32_AVAILABLE = True
except ImportError:
    PYWIN32_AVAILABLE = False

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

PIPE_NAME = r"\\.\pipe\mageni_service"
MAX_MESSAGE_SIZE = 1024 * 1024
CONNECT_TIMEOUT = 5  # secondes
READ_TIMEOUT = 30    # secondes


# ============================================================================
# CLIENT PIPE
# ============================================================================

class PipeClient:
    """
    Client pour communiquer avec le service Mageni via named pipe.

    Utilisation :
        client = PipeClient()
        if client.connect():
            response = client.send_command("PING")
            print(response)
            client.disconnect()
    """

    def __init__(self):
        if not PYWIN32_AVAILABLE:
            raise ImportError(
                "pywin32 est requis. Installe-le avec : pip install pywin32"
            )

        self._handle = None
        self._connected = False

    # ========================================================================
    # CONNEXION
    # ========================================================================

    def connect(self, timeout: int = CONNECT_TIMEOUT) -> bool:
        """
        Se connecte au service.

        Args:
            timeout: Délai max en secondes

        Returns:
            True si connecté
        """
        if self._connected:
            return True

        start = time.time()
        while time.time() - start < timeout:
            try:
                self._handle = win32file.CreateFile(
                    PIPE_NAME,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0, None,
                    win32file.OPEN_EXISTING,
                    0, None
                )
                self._connected = True
                logger.debug("✅ Connecté au service Mageni")
                return True
            except pywintypes.error as e:
                # ERROR_PIPE_BUSY : le service est occupé, on réessaie
                if e.winerror == 231:
                    time.sleep(0.5)
                    continue
                # ERROR_FILE_NOT_FOUND : le service n'est pas démarré
                if e.winerror == 2:
                    logger.debug("Service Mageni non démarré")
                    return False
                logger.debug(f"Erreur connexion pipe : {e}")
                return False

        logger.warning(f"⏱️ Timeout connexion au service ({timeout}s)")
        return False

    def disconnect(self):
        """Ferme la connexion."""
        if self._handle:
            try:
                win32file.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None
            self._connected = False
            logger.debug("🔌 Déconnecté du service")

    def is_connected(self) -> bool:
        return self._connected

    # ========================================================================
    # COMMUNICATION
    # ========================================================================

    def send_command(self, action: str, params: Optional[Dict] = None,
                     timeout: int = READ_TIMEOUT) -> Optional[Dict]:
        """
        Envoie une commande au service et attend la réponse.

        Args:
            action: Nom de la commande (ex: "PING", "SCAN_FILE")
            params: Paramètres optionnels
            timeout: Délai max en secondes

        Returns:
            Réponse JSON (dict) ou None si échec
        """
        if not self._connected:
            if not self.connect():
                return {"status": "error", "error": "Service non disponible"}

        try:
            # Envoie la commande
            command = {"action": action, "params": params or {}}
            data = json.dumps(command).encode("utf-8")
            win32file.WriteFile(self._handle, data)

            # Attend la réponse (avec timeout)
            start = time.time()
            while time.time() - start < timeout:
                try:
                    # Vérifie si des données sont disponibles
                    avail = win32pipe.PeekNamedPipe(self._handle, 0)[1]
                    if avail > 0:
                        _, response_data = win32file.ReadFile(
                            self._handle, MAX_MESSAGE_SIZE
                        )
                        response = json.loads(response_data.decode("utf-8"))
                        return response
                    time.sleep(0.05)
                except pywintypes.error as e:
                    if e.winerror == 232:  # Pipe fermé
                        self._connected = False
                        return {"status": "error", "error": "Connexion perdue"}
                    raise

            logger.warning(f"⏱️ Timeout attente réponse ({timeout}s)")
            return {"status": "error", "error": "Timeout"}

        except Exception as e:
            logger.error(f"Erreur envoi commande : {e}")
            self._connected = False
            return {"status": "error", "error": str(e)}

    # ========================================================================
    # RACCOURCIS
    # ========================================================================

    def ping(self) -> bool:
        """Teste si le service répond."""
        resp = self.send_command("PING")
        return resp and resp.get("status") == "ok"

    def get_status(self) -> Optional[Dict]:
        """Récupère l'état du service."""
        resp = self.send_command("GET_STATUS")
        if resp and resp.get("status") == "ok":
            return resp.get("data")
        return None

    def scan_file(self, filepath: str) -> Optional[Dict]:
        """Scanne un fichier via le service."""
        resp = self.send_command("SCAN_FILE", {"filepath": filepath})
        if resp and resp.get("status") == "ok":
            return resp.get("data")
        return None


# ============================================================================
# TEST
# ============================================================================

def test_pipe_client():
    """Test du client pipe (nécessite le serveur)."""
    print("=" * 60)
    print("🧪 TEST DU CLIENT PIPE")
    print("=" * 60 + "\n")

    # Crée le client
    client = PipeClient()

    # Test 1 : Connexion
    print("🧪 Test 1 : Connexion")
    if not client.connect():
        print("   ❌ Service non démarré")
        print("   💡 Lance d'abord : python -m mageni_core.ipc.pipe_server")
        return
    print("   ✅ Connecté\n")

    # Test 2 : PING
    print("🧪 Test 2 : PING")
    assert client.ping() is True
    print("   ✅ OK\n")

    # Test 3 : GET_STATUS
    print("🧪 Test 3 : GET_STATUS")
    status = client.get_status()
    print(f"   Statut : {status}")
    assert status is not None
    print("   ✅ OK\n")

    # Test 4 : SCAN_FILE
    print("🧪 Test 4 : SCAN_FILE")
    test_file = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "test_client.txt"
    )
    with open(test_file, "w") as f:
        f.write("test client pipe")

    result = client.scan_file(test_file)
    print(f"   Résultat : {result}")
    assert result is not None
    assert result["verdict"] == "CLEAN"
    print("   ✅ OK\n")

    os.remove(test_file)

    # Test 5 : Déconnexion
    print("🧪 Test 5 : Déconnexion")
    client.disconnect()
    assert client.is_connected() is False
    print("   ✅ OK\n")

    print("=" * 60)
    print("✅ TOUS LES TESTS PASSENT")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    test_pipe_client()
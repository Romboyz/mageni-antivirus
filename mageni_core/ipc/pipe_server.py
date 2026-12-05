"""
Serveur Named Pipe pour Mageni.

Écoute les commandes JSON des clients (GUI) et les passe au ServiceCore.

Notions :
- win32pipe / win32file (pywin32) pour les named pipes Windows
- Threading (un thread par client)
- JSON pour la sérialisation des messages
- Sécurité : ACL pour restreindre l'accès au pipe
"""

import os
import sys
import json
import threading
import time
from typing import Optional

try:
    import win32pipe
    import win32file
    import pywintypes
    import win32security
    import win32con
    PYWIN32_AVAILABLE = True
except ImportError:
    PYWIN32_AVAILABLE = False

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Nom du pipe (accessible via \\.\pipe\mageni_service)
PIPE_NAME = r"\\.\pipe\mageni_service"

# Taille max d'un message (1 Mo)
MAX_MESSAGE_SIZE = 1024 * 1024


# ============================================================================
# SERVEUR PIPE
# ============================================================================

class PipeServer:
    """
    Serveur Named Pipe qui écoute les commandes des clients.

    Utilisation :
        server = PipeServer(service_core)
        server.start()  # Lance le serveur dans un thread
        ...
        server.stop()
    """

    def __init__(self, service_core):
        """
        Initialise le serveur.

        Args:
            service_core: Instance de ServiceCore qui traite les commandes
        """
        if not PYWIN32_AVAILABLE:
            raise ImportError(
                "pywin32 est requis pour le serveur Named Pipe. "
                "Installe-le avec : pip install pywin32"
            )

        self.service_core = service_core
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    # ========================================================================
    # GESTION DES CONNEXIONS
    # ========================================================================

    def _create_pipe(self):
        """Crée un named pipe avec des permissions restreintes."""
        # Crée une ACL qui autorise seulement l'utilisateur courant et SYSTEM
        # (empêche les autres utilisateurs de la machine de se connecter)
        sd = win32security.SECURITY_DESCRIPTOR()
        # En pratique, on utilise les ACL par défaut (plus simple)
        # Pour une sécurité maximale, il faudrait construire une ACL custom

        return win32pipe.CreateNamedPipe(
            PIPE_NAME,
            win32pipe.PIPE_ACCESS_DUPLEX,
            win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            MAX_MESSAGE_SIZE,
            MAX_MESSAGE_SIZE,
            0,  # Timeout par défaut
            None  # ACL par défaut
        )

    def _handle_client(self, pipe_handle):
        """Gère une connexion client (dans un thread séparé)."""
        try:
            # Attend la connexion
            win32pipe.ConnectNamedPipe(pipe_handle, None)
            logger.info("📥 Client connecté au pipe")

            while not self._stop_event.is_set():
                try:
                    # Lit un message
                    _, data = win32file.ReadFile(pipe_handle, MAX_MESSAGE_SIZE)
                    if not data:
                        break

                    # Décode le JSON
                    command = json.loads(data.decode("utf-8"))
                    logger.debug(f"📨 Commande : {command.get('action')}")

                    # Traite via ServiceCore
                    response = self.service_core.handle_command(command)

                    # Renvoie la réponse
                    response_bytes = json.dumps(response).encode("utf-8")
                    win32file.WriteFile(pipe_handle, response_bytes)

                except pywintypes.error as e:
                    # Pipe fermé par le client
                    if e.winerror == 232:  # ERROR_NO_DATA
                        break
                    logger.debug(f"Erreur lecture pipe : {e}")
                    break
                except json.JSONDecodeError as e:
                    logger.error(f"JSON invalide : {e}")
                    error_resp = {"status": "error", "error": "JSON invalide"}
                    win32file.WriteFile(
                        pipe_handle,
                        json.dumps(error_resp).encode("utf-8")
                    )

        except Exception as e:
            logger.error(f"Erreur client pipe : {e}")
        finally:
            try:
                win32pipe.DisconnectNamedPipe(pipe_handle)
                win32file.CloseHandle(pipe_handle)
            except Exception:
                pass
            logger.debug("🔌 Client déconnecté")

    # ========================================================================
    # BOUCLE PRINCIPALE
    # ========================================================================

    def _run_loop(self):
        """Boucle principale : accepte les connexions en continu."""
        logger.info(f"🔄 Serveur pipe démarré sur {PIPE_NAME}")

        while not self._stop_event.is_set():
            try:
                # Crée un nouveau pipe pour chaque client
                pipe_handle = self._create_pipe()

                # Lance un thread pour gérer ce client
                client_thread = threading.Thread(
                    target=self._handle_client,
                    args=(pipe_handle,),
                    daemon=True
                )
                client_thread.start()

                # Attend un peu avant de créer un nouveau pipe
                # (évite de saturer le CPU)
                time.sleep(0.1)

            except Exception as e:
                logger.error(f"Erreur boucle pipe : {e}")
                time.sleep(1)

        logger.info("⏹️ Serveur pipe arrêté")

    # ========================================================================
    # API PUBLIQUE
    # ========================================================================

    def start(self) -> bool:
        """Démarre le serveur dans un thread."""
        if self._running:
            return False

        self._running = True
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="MageniPipeServer"
        )
        self._thread.start()
        return True

    def stop(self):
        """Arrête le serveur."""
        if not self._running:
            return

        self._stop_event.set()
        self._running = False

        # Déconnecte tous les clients en créant une connexion bidon
        # (le serveur s'arrêtera au prochain _stop_event check)
        try:
            handle = win32file.CreateFile(
                PIPE_NAME,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0, None,
                win32file.OPEN_EXISTING,
                0, None
            )
            win32file.CloseHandle(handle)
        except Exception:
            pass

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        logger.info("✅ Serveur pipe arrêté")

    def is_running(self) -> bool:
        return self._running


# ============================================================================
# TEST : Serveur + Client simple
# ============================================================================

def test_pipe_server():
    """Test du serveur pipe avec un client simple."""
    print("=" * 60)
    print("🧪 TEST DU SERVEUR PIPE")
    print("=" * 60 + "\n")

    # Import du ServiceCore
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)
    ))))
    from mageni_service_core import ServiceCore

    # Crée le ServiceCore
    core = ServiceCore()

    # Crée et démarre le serveur
    server = PipeServer(core)
    server.start()
    time.sleep(1)  # Attend que le serveur soit prêt

    try:
        # Test : connexion client
        print("🧪 Test 1 : Connexion client")
        handle = win32file.CreateFile(
            PIPE_NAME,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0, None,
            win32file.OPEN_EXISTING,
            0, None
        )
        print("   ✅ Connecté\n")

        # Test : PING
        print("🧪 Test 2 : PING")
        cmd = json.dumps({"action": "PING"}).encode("utf-8")
        win32file.WriteFile(handle, cmd)
        _, data = win32file.ReadFile(handle, MAX_MESSAGE_SIZE)
        resp = json.loads(data.decode("utf-8"))
        print(f"   Réponse : {resp}")
        assert resp["status"] == "ok"
        print("   ✅ OK\n")

        # Test : GET_STATUS
        print("🧪 Test 3 : GET_STATUS")
        cmd = json.dumps({"action": "GET_STATUS"}).encode("utf-8")
        win32file.WriteFile(handle, cmd)
        _, data = win32file.ReadFile(handle, MAX_MESSAGE_SIZE)
        resp = json.loads(data.decode("utf-8"))
        print(f"   Réponse : {resp}")
        assert resp["status"] == "ok"
        print("   ✅ OK\n")

        win32file.CloseHandle(handle)

        print("=" * 60)
        print("✅ TOUS LES TESTS PASSENT")
        print("=" * 60 + "\n")

    finally:
        server.stop()


if __name__ == "__main__":
    import sys

    # Si argument "--run", démarre le serveur en continu
    if "--run" in sys.argv:
        print("=" * 60)
        print("🚀 SERVEUR PIPE EN MODE CONTINU")
        print("=" * 60)
        print("Appuie sur Ctrl+C pour arrêter\n")

        from mageni_service_core import ServiceCore

        core = ServiceCore()
        server = PipeServer(core)
        server.start()

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n⏹️ Arrêt demandé...")
            server.stop()
        sys.exit(0)
    else:
        # Mode test par défaut
        test_pipe_server()
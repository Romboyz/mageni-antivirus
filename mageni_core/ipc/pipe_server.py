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
import psutil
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
        """Crée un named pipe avec des permissions restreintes (ACL)."""
        try:
            import win32security
            import win32con
            import win32api
            
            # Crée un descripteur de sécurité
            sd = win32security.SECURITY_DESCRIPTOR()
            
            # Récupère le SID de l'utilisateur courant
            username = win32api.GetUserName()
            user_sid, _, _ = win32security.LookupAccountName(None, username)
            
            # SID de SYSTEM et Administrateurs
            system_sid = win32security.CreateWellKnownSid(
                win32security.WinLocalSystemSid, None
            )
            admin_sid = win32security.CreateWellKnownSid(
                win32security.WinBuiltinAdministratorsSid, None
            )
            
            # Crée la DACL
            dacl = win32security.ACL()
            
            # Autorise SYSTEM (accès total)
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION,
                win32con.GENERIC_ALL,
                system_sid
            )
            
            # Autorise Administrateurs (accès total)
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION,
                win32con.GENERIC_ALL,
                admin_sid
            )
            
            # Autorise l'utilisateur courant (accès total)
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION,
                win32con.GENERIC_ALL,
                user_sid
            )
            
            # Assigne la DACL au descripteur
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            
            # Crée le pipe avec ces attributs de sécurité
            sa = win32security.SECURITY_ATTRIBUTES()
            sa.SECURITY_DESCRIPTOR = sd
            
            return win32pipe.CreateNamedPipe(
                PIPE_NAME,
                win32pipe.PIPE_ACCESS_DUPLEX,
                win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
                win32pipe.PIPE_UNLIMITED_INSTANCES,
                MAX_MESSAGE_SIZE,
                MAX_MESSAGE_SIZE,
                0,
                sa
            )
        except Exception as e:
            logger.error(f"❌ Erreur création pipe sécurisé : {e}")
            # Fallback : pipe sans ACL
            return win32pipe.CreateNamedPipe(
                PIPE_NAME,
                win32pipe.PIPE_ACCESS_DUPLEX,
                win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
                win32pipe.PIPE_UNLIMITED_INSTANCES,
                MAX_MESSAGE_SIZE,
                MAX_MESSAGE_SIZE,
                0,
                None
            )

    # ========================================================================
    # VALIDATION STRICTE DES COMMANDES
    # ========================================================================

    VALID_ACTIONS = {
        "PING",
        "GET_STATUS",
        "SCAN_FILE",
        "SCAN_DIRECTORY",
        "QUARANTINE",
        "DELETE_SECURE",
    }

    MAX_PARAMS_FIELDS = 10

    def _validate_command(self, command) -> tuple:
        """
        Valide une commande JSON avant de l'envoyer à ServiceCore.

        Returns:
            (valide, message_erreur)
        """
        # 1. Doit être un dict
        if not isinstance(command, dict):
            return False, "Commande doit être un objet JSON"

        # 2. Champ action obligatoire et string
        action = command.get("action")
        if not isinstance(action, str) or not action:
            return False, "Champ 'action' manquant ou invalide"

        # 3. Whitelist d'actions
        if action not in self.VALID_ACTIONS:
            return False, f"Action non autorisée : {action}"

        # 4. params doit être un dict (ou absent)
        params = command.get("params")
        if params is not None:
            if not isinstance(params, dict):
                return False, "Champ 'params' doit être un objet JSON"

            # 5. Limite le nombre de champs
            if len(params) > self.MAX_PARAMS_FIELDS:
                return False, f"Trop de paramètres ({len(params)} > {self.MAX_PARAMS_FIELDS})"

            # 6. Valide les types des champs connus
            if "filepath" in params and not isinstance(params["filepath"], str):
                return False, "Champ 'filepath' doit être une chaîne"

            if "path" in params and not isinstance(params["path"], str):
                return False, "Champ 'path' doit être une chaîne"

            if "method" in params and params["method"] not in ("FAST", "SECURE", "PARANOID"):
                return False, f"Méthode invalide : {params['method']}"

        return True, "OK"

    def _handle_client(self, pipe_handle):
        """Gère une connexion client (dans un thread séparé)."""
        try:
            # Attend la connexion
            win32pipe.ConnectNamedPipe(pipe_handle, None)

            # Vérifie l'identité du client (doit être un processus Mageni)
            try:
                client_pid = win32pipe.GetNamedPipeClientProcessId(pipe_handle)
                client_proc = psutil.Process(client_pid)
                client_name = client_proc.name().lower()

                if 'mageni' not in client_name and 'python' not in client_name:
                    logger.warning(
                        f"⛔ Connexion refusée : processus non autorisé "
                        f"'{client_name}' (PID {client_pid})"
                    )
                    win32pipe.DisconnectNamedPipe(pipe_handle)
                    win32file.CloseHandle(pipe_handle)
                    return
                logger.info(f"✅ Client autorisé : {client_name} (PID {client_pid})")
            except Exception as e:
                logger.warning(f"⚠️ Impossible de vérifier le client : {e}")

            logger.info("📥 Client connecté au pipe")

            while not self._stop_event.is_set():
                try:
                    # Lit un message
                    _, data = win32file.ReadFile(pipe_handle, MAX_MESSAGE_SIZE)
                    if not data:
                        break

                    # Décode le JSON
                    command = json.loads(data.decode("utf-8"))

                    # === VALIDATION STRICTE ===
                    valid, error_msg = self._validate_command(command)
                    if not valid:
                        logger.warning(f"⛔ Commande rejetée : {error_msg}")
                        error_resp = {"status": "error", "error": error_msg}
                        win32file.WriteFile(
                            pipe_handle,
                            json.dumps(error_resp).encode("utf-8")
                        )
                        continue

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
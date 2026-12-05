"""
Service Windows pour Mageni Antivirus.

Ce service tourne en arrière-plan avec les droits SYSTEM et expose
un Named Pipe pour que la GUI puisse envoyer des commandes.

Installation :
    python mageni_service.py install
    python mageni_service.py start

Désinstallation :
    python mageni_service.py stop
    python mageni_service.py remove
"""

import os
import sys
import time
import threading

# Ajoute la racine au PYTHONPATH
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import win32serviceutil
import win32service
import win32event
import servicemanager

from mageni_core.utils.logger import get_logger
from mageni_core.ipc.pipe_server import PipeServer

logger = get_logger()


# ============================================================================
# SERVICE WINDOWS
# ============================================================================

class MageniService(win32serviceutil.ServiceFramework):
    """
    Service Windows Mageni.

    Ce service :
    - Démarre automatiquement au boot
    - Tourne en SYSTEM (droits admin)
    - Lance le PipeServer pour la communication IPC
    """

    _svc_name_ = "MageniService"
    _svc_display_name_ = "Mageni Antivirus Service"
    _svc_description_ = (
        "Service de protection Mageni Antivirus. "
        "Fournit l'analyse, la quarantaine et la surveillance en temps réel."
    )

    def __init__(self, args):
        super().__init__(args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self._stop_event = threading.Event()
        self._server = None
        self._core = None

    def SvcStop(self):
        """Appelé quand on demande l'arrêt du service."""
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        logger.info("⏹️ Arrêt du service Mageni demandé...")

        self._stop_event.set()
        win32event.SetEvent(self.hWaitStop)

        if self._server:
            self._server.stop()
            logger.info("✅ PipeServer arrêté")

    def SvcDoRun(self):
        """Point d'entrée principal du service."""
        servicemanager.LogInfoMsg("MageniService démarré")
        logger.info("🚀 Service Mageni démarré")

        try:
            # Initialise le ServiceCore
            from mageni_service_core import ServiceCore
            self._core = ServiceCore()
            logger.info("✅ ServiceCore initialisé")

            # Lance le serveur de pipe
            self._server = PipeServer(self._core)
            self._server.start()
            logger.info("✅ PipeServer démarré")

            # Attend l'arrêt
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)

        except Exception as e:
            logger.exception(f"❌ Erreur fatale du service : {e}")
            servicemanager.LogErrorMsg(f"MageniService erreur : {e}")
        finally:
            logger.info("⏹️ Service Mageni arrêté")


# ============================================================================
# POINT D'ENTRÉE
# ============================================================================

if __name__ == "__main__":
    if len(sys.argv) == 1:
        # Lancé par Windows (pas d'arguments) → mode service
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(MageniService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        # Lancé par l'utilisateur (install/start/stop/remove)
        win32serviceutil.HandleCommandLine(MageniService)
"""
Service Windows pour Mageni Antivirus.
"""

import os
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import win32serviceutil
import win32service
import win32event
import servicemanager

from mageni_core.utils.logger import get_logger
from mageni_core.ipc.pipe_server import PipeServer

logger = get_logger()


class MageniService(win32serviceutil.ServiceFramework):

    _svc_name_ = "MageniService"

    _svc_display_name_ = "Mageni Antivirus Service"

    _svc_description_ = (
        "Service de protection Mageni Antivirus. "
        "Fournit l'analyse, la quarantaine et la surveillance en temps réel."
    )

    def __init__(self, args):

        super().__init__(args)

        self.hWaitStop = win32event.CreateEvent(
            None,
            0,
            0,
            None
        )

        self._stop_event = threading.Event()

        self._server = None
        self._core = None

    # ========================================================
    # ARRÊT
    # ========================================================

    def SvcStop(self):

        self.ReportServiceStatus(
            win32service.SERVICE_STOP_PENDING
        )

        logger.warning(
            "[SERVICE] Arrêt demandé"
        )

        self._stop_event.set()

        win32event.SetEvent(
            self.hWaitStop
        )

        if self._server:

            try:

                self._server.stop()

                logger.info(
                    "[SERVICE] PipeServer arrêté"
                )

            except Exception:

                logger.exception(
                    "[SERVICE] Erreur arrêt PipeServer"
                )

        if self._core:

            try:

                self._core.stop_sysmon()

            except Exception:

                logger.exception(
                    "[SERVICE] Erreur arrêt Sysmon"
                )

    # ========================================================
    # DÉMARRAGE
    # ========================================================

    def SvcDoRun(self):

        servicemanager.LogInfoMsg(
            "MageniService démarré"
        )

        logger.warning(
            "[SERVICE] SvcDoRun exécuté"
        )

        try:

            # Initialisation du cœur logique.

            logger.info(
                "[SERVICE] Initialisation ServiceCore"
            )

            from mageni_service_core import ServiceCore

            self._core = ServiceCore()

            logger.info(
                "[SERVICE] ServiceCore initialisé"
            )

            # Démarrage Sysmon.

            logger.warning(
                "[SERVICE] Appel start_sysmon()"
            )

            sysmon_ok = self._core.start_sysmon()

            if sysmon_ok:

                logger.warning(
                    "[SERVICE] Sysmon opérationnel"
                )

            else:

                logger.error(
                    "[SERVICE] Sysmon indisponible"
                )

            # Démarrage PipeServer.

            logger.info(
                "[SERVICE] Initialisation PipeServer"
            )

            self._server = PipeServer(
                self._core
            )

            self._server.start()

            logger.info(
                "[SERVICE] PipeServer démarré"
            )

            # Attente arrêt.

            win32event.WaitForSingleObject(
                self.hWaitStop,
                win32event.INFINITE
            )

        except Exception as e:

            logger.exception(
                f"[SERVICE] Erreur fatale : {e}"
            )

            servicemanager.LogErrorMsg(
                f"MageniService erreur : {e}"
            )

        finally:

            logger.warning(
                "[SERVICE] Nettoyage du service"
            )

            if self._server:

                try:
                    self._server.stop()
                except Exception:
                    logger.exception(
                        "[SERVICE] Erreur nettoyage PipeServer"
                    )

            if self._core:

                try:
                    self._core.stop_sysmon()
                except Exception:
                    logger.exception(
                        "[SERVICE] Erreur nettoyage Sysmon"
                    )

            logger.warning(
                "[SERVICE] Service arrêté"
            )


# ============================================================
# POINT D'ENTRÉE
# ============================================================

if __name__ == "__main__":

    if len(sys.argv) == 1:

        servicemanager.Initialize()

        servicemanager.PrepareToHostSingle(
            MageniService
        )

        servicemanager.StartServiceCtrlDispatcher()

    else:

        win32serviceutil.HandleCommandLine(
            MageniService
        )
"""
Patch simplifié : intégration du PipeClient dans app.py.
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(BASE_DIR, "mageni_gui", "app.py")


def main():
    with open(PATH, "r", encoding="utf-8") as f:
        content = f.read()

    if "PipeClient" in content:
        print("✅ app.py : déjà patché")
        return True

    # ----------------------------------------------------------------
    # 1) Import
    # ----------------------------------------------------------------
    old_import = "from mageni_core.monitoring.ransomware_monitor import RansomwareMonitor"
    new_import = (
        "from mageni_core.monitoring.ransomware_monitor import RansomwareMonitor\n"
        "from mageni_core.ipc.pipe_client import PipeClient"
    )
    if old_import not in content:
        print("❌ Import RansomwareMonitor introuvable")
        return False
    content = content.replace(old_import, new_import, 1)

    # ----------------------------------------------------------------
    # 2) Attributs dans __init__
    # ----------------------------------------------------------------
    old_init = """        # Moniteur Ransomware
        self.ransomware_monitor = None"""
    new_init = """        # Moniteur Ransomware
        self.ransomware_monitor = None

        # Client IPC (service Windows)
        self.pipe_client = None
        self.service_available = False"""
    if old_init not in content:
        print("❌ Bloc __init__ (Ransomware) introuvable")
        return False
    content = content.replace(old_init, new_init, 1)

    # ----------------------------------------------------------------
    # 3) Méthodes IPC : insérées juste avant "def run(self):"
    # ----------------------------------------------------------------
    marker = "    def run(self):"
    if marker not in content:
        print("❌ Marqueur 'def run(self):' introuvable")
        return False

    new_methods = '''    # ========================================================================
    # SERVICE IPC
    # ========================================================================

    def connect_to_service(self) -> bool:
        """Tente de se connecter au service Windows via named pipe."""
        try:
            self.pipe_client = PipeClient()
            if self.pipe_client.connect(timeout=3) and self.pipe_client.ping():
                self.service_available = True
                logger.info("✅ Connecté au service Mageni")
                self.statusbar.set_status("Service Mageni connecté", "success")
                return True
            else:
                logger.info("ℹ️ Service Mageni non disponible (mode dégradé)")
                if self.pipe_client:
                    self.pipe_client.disconnect()
                    self.pipe_client = None
        except Exception as e:
            logger.debug(f"Connexion service échouée : {e}")
        self.service_available = False
        return False

    def disconnect_from_service(self):
        """Ferme la connexion au service."""
        if self.pipe_client:
            self.pipe_client.disconnect()
            self.pipe_client = None
        self.service_available = False

    def scan_file_via_service(self, filepath: str) -> dict:
        """Scanne un fichier via le service (ou fallback local)."""
        if self.service_available and self.pipe_client:
            result = self.pipe_client.scan_file(filepath)
            if result:
                return result
            logger.warning("⚠️ Service indisponible, fallback local")
            self.service_available = False

        # Fallback : scanner local
        from mageni_core.engine.scanner import Scanner
        scanner = Scanner()
        scanner.initialize()
        result = scanner.scan_file(filepath)
        return {
            "filepath": result.filepath,
            "verdict": result.verdict.value,
            "score": result.score,
            "threats": [
                {"name": t.malware_name, "level": t.threat_level}
                for t in result.threats
            ]
        }

    def run(self):'''

    content = content.replace(marker, new_methods, 1)

    # ----------------------------------------------------------------
    # 4) Connexion dans run()
    # ----------------------------------------------------------------
    old_run = """        # Démarre la surveillance ransomware
        self.root.after(2000, self.start_ransomware_monitor)"""
    new_run = """        # Démarre la surveillance ransomware
        self.root.after(2000, self.start_ransomware_monitor)

        # Tente de se connecter au service IPC
        self.root.after(500, self.connect_to_service)"""
    if old_run not in content:
        print("❌ Bloc run() (Ransomware) introuvable")
        return False
    content = content.replace(old_run, new_run, 1)

    # ----------------------------------------------------------------
    # 5) Déconnexion dans _quit_app()
    # ----------------------------------------------------------------
    old_quit = """        # Arrête la surveillance ransomware
        self.stop_ransomware_monitor()"""
    new_quit = """        # Arrête la surveillance ransomware
        self.stop_ransomware_monitor()

        # Déconnecte du service IPC
        self.disconnect_from_service()"""
    if old_quit not in content:
        print("❌ Bloc _quit_app() (Ransomware) introuvable")
        return False
    content = content.replace(old_quit, new_quit, 1)

    # ----------------------------------------------------------------
    # 6) Écrit
    # ----------------------------------------------------------------
    with open(PATH, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ app.py : PipeClient intégré")
    return True


if __name__ == "__main__":
    print("=" * 60)
    print("🔧 PATCH : Intégration PipeClient dans app.py")
    print("=" * 60)
    ok = main()
    print("=" * 60)
    sys.exit(0 if ok else 1)
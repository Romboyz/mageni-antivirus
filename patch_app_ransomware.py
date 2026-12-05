"""
Patch : intégration du RansomwareMonitor dans app.py.

Ajoute :
- Import du module
- Initialisation dans __init__
- Démarrage dans run()
- Arrêt dans _quit_app()
- Callback de notification
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(BASE_DIR, "mageni_gui", "app.py")


def main():
    with open(PATH, "r", encoding="utf-8") as f:
        content = f.read()

    if "RansomwareMonitor" in content:
        print("✅ app.py : déjà patché")
        return True

    # ----------------------------------------------------------------
    # 1) Ajoute l'import
    # ----------------------------------------------------------------
    old_import = "from mageni_core.monitoring.usb_monitor import USBMonitor"
    new_import = (
        "from mageni_core.monitoring.usb_monitor import USBMonitor\n"
        "from mageni_core.monitoring.ransomware_monitor import RansomwareMonitor"
    )
    if old_import not in content:
        print("❌ Import USBMonitor introuvable")
        return False
    content = content.replace(old_import, new_import, 1)

    # ----------------------------------------------------------------
    # 2) Ajoute l'attribut dans __init__
    # ----------------------------------------------------------------
    old_init = """        # Moniteur USB
        self.usb_monitor = None"""
    new_init = """        # Moniteur USB
        self.usb_monitor = None

        # Moniteur Ransomware
        self.ransomware_monitor = None"""
    if old_init not in content:
        print("❌ Bloc __init__ (USB) introuvable")
        return False
    content = content.replace(old_init, new_init, 1)

    # ----------------------------------------------------------------
    # 3) Ajoute les méthodes start/stop + callback
    #    On les insère juste avant "def run(self):"
    # ----------------------------------------------------------------
    marker = "    def run(self):"
    if marker not in content:
        print("❌ Marqueur 'def run(self):' introuvable")
        return False

    new_methods = '''    # ========================================================================
    # RANSOMWARE MONITOR
    # ========================================================================

    def start_ransomware_monitor(self):
        """Démarre la surveillance ransomware."""
        if self.ransomware_monitor is not None:
            return

        try:
            self.ransomware_monitor = RansomwareMonitor(
                on_alert=self._on_ransomware_alert,
                files_threshold=50,
                time_window=10
            )

            if self.ransomware_monitor.start():
                logger.info("🛡️ Surveillance ransomware démarrée")
                self.statusbar.set_status(
                    "Surveillance ransomware active", "success"
                )
            else:
                logger.warning("Impossible de démarrer la surveillance ransomware")
                self.ransomware_monitor = None
        except Exception as e:
            logger.error(f"Erreur démarrage ransomware monitor : {e}")
            self.ransomware_monitor = None

    def stop_ransomware_monitor(self):
        """Arrête la surveillance ransomware."""
        if self.ransomware_monitor:
            self.ransomware_monitor.stop()
            self.ransomware_monitor = None
            logger.info("Surveillance ransomware arrêtée")

    def _on_ransomware_alert(self, alert_type: str, description: str):
        """
        Appelé quand le moniteur ransomware détecte une menace.

        IMPORTANT : appelé depuis un thread non-UI.
        On utilise root.after() pour revenir sur le thread UI.
        """
        self.root.after(0, lambda: self._show_ransomware_alert(
            alert_type, description
        ))

    def _show_ransomware_alert(self, alert_type: str, description: str):
        """Affiche la notification ransomware (thread UI)."""
        # Statusbar
        self.statusbar.set_status(
            f"🚨 RANSOMWARE : {alert_type}", "error"
        )

        # Notification popup
        try:
            Notification(
                self.root,
                title="🚨 Alerte Ransomware",
                message=description + "\\n\\nVérifiez immédiatement vos fichiers.",
                kind="error",
                duration=15000,
                on_click=lambda: self._navigate("threats")
            )
        except Exception as e:
            logger.error(f"Erreur notification ransomware : {e}")

        # Enregistre dans la DB
        try:
            from mageni_core.management.database import Database
            db = Database()
            db.add_alert(
                alert_type=alert_type,
                severity="CRITICAL",
                source="ransomware",
                target="",
                pid=0,
                description=description
            )
        except Exception as e:
            logger.error(f"Erreur sauvegarde alerte ransomware : {e}")

        # Rafraîchit la statusbar
        self._update_status_stats()

    def run(self):'''

    content = content.replace(marker, new_methods, 1)

    # ----------------------------------------------------------------
    # 4) Ajoute le démarrage dans run()
    # ----------------------------------------------------------------
    old_run = """        # Démarre la surveillance USB
        self.root.after(1500, self.start_usb_monitor)"""
    new_run = """        # Démarre la surveillance USB
        self.root.after(1500, self.start_usb_monitor)

        # Démarre la surveillance ransomware
        self.root.after(2000, self.start_ransomware_monitor)"""
    if old_run not in content:
        print("❌ Bloc run() (USB) introuvable")
        return False
    content = content.replace(old_run, new_run, 1)

    # ----------------------------------------------------------------
    # 5) Ajoute l'arrêt dans _quit_app()
    # ----------------------------------------------------------------
    old_quit = """        # Arrête la surveillance USB
        self.stop_usb_monitor()"""
    new_quit = """        # Arrête la surveillance USB
        self.stop_usb_monitor()

        # Arrête la surveillance ransomware
        self.stop_ransomware_monitor()"""
    if old_quit not in content:
        print("❌ Bloc _quit_app() (USB) introuvable")
        return False
    content = content.replace(old_quit, new_quit, 1)

    # ----------------------------------------------------------------
    # 6) Écrit
    # ----------------------------------------------------------------
    with open(PATH, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ app.py : RansomwareMonitor intégré")
    return True


if __name__ == "__main__":
    print("=" * 60)
    print("🔧 PATCH : Intégration RansomwareMonitor dans app.py")
    print("=" * 60)
    ok = main()
    print("=" * 60)
    sys.exit(0 if ok else 1)
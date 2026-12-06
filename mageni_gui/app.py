"""
Application principale de Mageni GUI.
"""

import tkinter as tk
import sys
import os
from tkinter import messagebox
from typing import Dict

from mageni_gui.theme import apply_theme, Colors, Fonts, Sizes
from mageni_gui.widgets.sidebar import Sidebar
from mageni_gui.widgets.topbar import TopBar
from mageni_gui.widgets.statusbar import StatusBar
from mageni_gui.views.home_view import HomeView
from mageni_gui.views.scan_view import ScanView
from mageni_gui.views.quarantine_view import QuarantineView
from mageni_gui.views.history_view import HistoryView
from mageni_gui.views.update_view import UpdateView
from mageni_gui.views.settings_view import SettingsView
from mageni_gui.widgets.notification import Notification
from mageni_core.monitoring.realtime_protector import RealtimeProtector
from mageni_core.utils.logger import get_logger
from mageni_gui.views.help_view import HelpView
from mageni_gui.widgets.tray import MageniTray
from mageni_gui.views.processes_view import ProcessesView
from mageni_gui.views.threats_view import ThreatsView
from mageni_core.monitoring.usb_monitor import USBMonitor
from mageni_core.monitoring.ransomware_monitor import RansomwareMonitor
from mageni_core.ipc.pipe_client import PipeClient

logger = get_logger()


class MageniApp:
    """Application principale Mageni."""
    
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("🛡️ Mageni Antivirus")
        self.root.geometry(
            f"{Sizes.WINDOW_DEFAULT_WIDTH}x{Sizes.WINDOW_DEFAULT_HEIGHT}"
        )
        self.root.minsize(Sizes.WINDOW_MIN_WIDTH, Sizes.WINDOW_MIN_HEIGHT)
        
        # Icône de la fenêtre (compatible dev et .exe)
        try:
            if getattr(sys, 'frozen', False):
                # Mode .exe : icône à côté de l'exécutable
                base_dir = os.path.dirname(sys.executable)
            else:
                # Mode dev : racine du projet
                base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            
            icon_path = os.path.join(base_dir, "icon.ico")
            
            if os.path.exists(icon_path):
                self.root.iconbitmap(default=icon_path)
                logger.info(f"🎨 Icône chargée : {icon_path}")
            else:
                logger.debug(f"Icône introuvable : {icon_path}")
        except Exception as e:
            logger.debug(f"Erreur icône : {e}")
        
        # Applique le thème
        apply_theme(self.root)
        
        # Stockage des vues
        self.views: Dict[str, tk.Frame] = {}
        self.current_view = None

        # Protection temps réel
        self.protector = None
        self.realtime_enabled = False

        # Moniteur USB
        self.usb_monitor = None

        # Moniteur Ransomware
        self.ransomware_monitor = None

        # Client IPC (service Windows)
        self.pipe_client = None
        self.service_available = False

        # Systray
        self.tray = None
        
        self._build_layout()
        self._show_view("home")
    
    def _build_layout(self):
        """Construit le layout principal."""
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_columnconfigure(1, weight=1)
        
        # Sidebar
        self.sidebar = Sidebar(self.root, on_navigate=self._show_view)
        self.sidebar.grid(row=0, column=0, rowspan=2, sticky="ns")
        
        # Container principal
        main_container = tk.Frame(self.root, bg=Colors.BG_PRIMARY)
        main_container.grid(row=0, column=1, sticky="nsew")
        
        main_container.grid_rowconfigure(1, weight=1)
        main_container.grid_columnconfigure(0, weight=1)
        
        # Topbar
        self.topbar = TopBar(main_container, title="Accueil")
        self.topbar.grid(row=0, column=0, sticky="ew")
        
        # Zone de contenu
        self.content_area = tk.Frame(main_container, bg=Colors.BG_PRIMARY)
        self.content_area.grid(row=1, column=0, sticky="nsew")
        
        # Statusbar
        self.statusbar = StatusBar(self.root)
        self.statusbar.grid(row=1, column=1, sticky="ew")
        
        self._update_status_stats()
    
    def _show_view(self, view_name: str):
        """Change la vue affichée."""
        # Cache la vue actuelle
        if self.current_view:
            self.current_view.pack_forget()
        
        # Crée la vue si nécessaire (lazy loading)
        if view_name not in self.views:
            self.views[view_name] = self._create_view(view_name)
        
        view = self.views[view_name]
        view.pack(fill="both", expand=True)
        self.current_view = view
        
        # Rafraîchit si méthode existe
        if hasattr(view, 'refresh'):
            try:
                view.refresh()
            except Exception as e:
                logger.error(f"Erreur refresh : {e}")
        
        # Titre de la topbar
        titles = {
            "home": "Accueil",
            "scan": "Analyse",
            "processes": "Processus",
            "threats": "Menaces & Alertes",
            "quarantine": "Quarantaine",
            "history": "Historique",
            "update": "Mises à jour",
            "help": "Aide",
            "settings": "Paramètres",
        }
        self.topbar.set_title(titles.get(view_name, "Mageni"))
        self.sidebar.set_active(view_name)
        self._update_status_stats()
    
    def _create_view(self, view_name: str) -> tk.Frame:
        """Crée la vue demandée."""
        if view_name == "home":
            return HomeView(self.content_area, on_navigate=self._navigate)
        elif view_name == "scan":
            return ScanView(
                self.content_area, 
                on_status=self._set_status,
                on_scan_finished=self._refresh_all_views
            )
        elif view_name == "processes":
            return ProcessesView(self.content_area, on_status=self._set_status)
        elif view_name == "threats":
            return ThreatsView(self.content_area, on_status=self._set_status)
        elif view_name == "quarantine":
            return QuarantineView(self.content_area, on_status=self._set_status)
        elif view_name == "history":
            return HistoryView(self.content_area, on_status=self._set_status)
        elif view_name == "update":
            return UpdateView(self.content_area, on_status=self._set_status)
        elif view_name == "help":
            return HelpView(self.content_area, on_status=self._set_status)
        elif view_name == "settings":
            return SettingsView(
                self.content_area,
                on_status=self._set_status,
                on_settings_saved=self._on_settings_saved
            )
        else:
            frame = tk.Frame(self.content_area, bg=Colors.BG_PRIMARY)
            tk.Label(
                frame,
                text=f"🚧 Vue '{view_name}' en construction",
                bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
                font=Fonts.TITLE_L
            ).pack(expand=True)
            return frame

    def _refresh_all_views(self):
        """Rafraîchit toutes les vues déjà chargées."""
        for name, view in self.views.items():
            if hasattr(view, 'refresh'):
                try:
                    view.refresh()
                except Exception as e:
                    logger.error(f"Erreur refresh {name} : {e}")
    
    def _navigate(self, view_name: str):
        """Navigation depuis les vues."""
        self._show_view(view_name)
    
    def _set_status(self, message: str, kind: str = "info"):
        """Change le message de statut."""
        self.statusbar.set_status(message, kind)
    
    def _update_status_stats(self):
        """Met à jour les stats de la statusbar."""
        try:
            from mageni_core.management.database import Database
            from config import DATABASE_FILE
            
            # Force le chemin ABSOLU
            db = Database(db_path=DATABASE_FILE)
            stats = db.get_statistics()
            
            # === DEBUG ===
            logger.debug(f"🔍 STATUSBAR : db={db.db_path}")
            logger.debug(f"🔍 STATUSBAR : stats={stats}")
            # =============
            
            total_scans = stats.get('total_scans', 0)
            total_alerts = stats.get('total_alerts', 0)           # ← TOTAL
            unack_alerts = stats.get('unacknowledged_alerts', 0)  # ← NON VUES
            total_quarantine = stats.get('total_quarantine', 0)
            realtime_enabled = "✅" if self.realtime_enabled else "⏸️"
            
            # Affiche le total des alertes, avec un marqueur "nouveau" si non vues
            alert_str = f"{total_alerts} alertes"
            if unack_alerts > 0 and unack_alerts != total_alerts:
                alert_str = f"{total_alerts} alertes ({unack_alerts} nouvelles)"

            text_final = (
                f"{realtime_enabled} Temps réel | "
                f"📊 {total_scans} scans | "
                f"🚨 {alert_str} | "
                f"🔒 {total_quarantine} quarantaine"
            )
            logger.debug(f"🔍 STATUSBAR : texte='{text_final}'")
            self.statusbar.set_stats(text_final)
            
            self.statusbar.set_stats(
                f"{realtime_enabled} Temps réel | "
                f"📊 {total_scans} scans | "
                f"🚨 {alert_str} | "
                f"🔒 {total_quarantine} quarantaine"
            )
        except Exception as e:
            logger.error(f"❌ Erreur status stats : {e}")
            self.statusbar.set_stats("")

    def start_usb_monitor(self):
        """Démarre la surveillance USB."""
        try:
            from mageni_core.engine.scanner import Scanner
            
            def on_usb_connect(path):
                """Appelé quand une clé USB est branchée."""
                # Notification immédiate
                self.root.after(0, lambda: self._on_usb_connected(path))
            
            def on_usb_disconnect(path):
                """Appelé quand une clé USB est retirée."""
                self.root.after(0, lambda: self._on_usb_disconnected(path))
            
            self.usb_monitor = USBMonitor(
                on_connect=on_usb_connect,
                on_disconnect=on_usb_disconnect,
                poll_interval=5
            )
            
            if self.usb_monitor.start():
                logger.info("🔌 Surveillance USB démarrée")
                
                # Déclenche pour les clés déjà branchées (avec un petit délai)
                self.root.after(3000, self.usb_monitor.trigger_initial_scan)
            else:
                logger.warning("Impossible de démarrer la surveillance USB")
        except Exception as e:
            logger.error(f"Erreur démarrage USB monitor : {e}")
    
    def _on_usb_connected(self, path: str):
        """Gère le branchement d'une clé USB."""
        logger.warning(f"🔌 Clé USB détectée : {path}")
        
        # Notification popup
        try:
            Notification(
                self.root,
                title="Clé USB détectée",
                message=f"Lecture de : {path}\n"
                        f"Analyse automatique en cours...",
                kind="info",
                duration=5000
            )
        except Exception:
            pass
        
        # Statusbar
        self.statusbar.set_status(f"📀 Analyse de {path}...", "info")
        
        # Crée une alerte
        try:
            from mageni_core.management.database import Database
            db = Database()
            db.add_alert(
                alert_type="USB_INSERTED",
                severity="LOW",
                source="usb",
                target=path,
                pid=0,
                description="Clé USB branchée - analyse automatique"
            )
        except Exception:
            pass
        
        # Lance l'analyse en thread
        import threading
        threading.Thread(
            target=self._scan_usb,
            args=(path,),
            daemon=True
        ).start()
    
    def _on_usb_disconnected(self, path: str):
        """Gère le retrait d'une clé USB."""
        logger.info(f"🔌 Clé USB retirée : {path}")
        self.statusbar.set_status(f"Clé retirée : {path}", "info")
    
    def _scan_usb(self, path: str):
        """Analyse une clé USB en arrière-plan."""
        try:
            from mageni_core.engine.scanner import Scanner
            scanner = Scanner()
            if not scanner.initialize():
                logger.error("Impossible d'initialiser le scanner pour USB")
                return
            
            results = scanner.custom_scan(path)
            threats = [r for r in results if r.verdict.value != "CLEAN"]
            
            # Retour au thread UI
            self.root.after(0, lambda: self._on_usb_scan_done(path, threats))
        
        except Exception as e:
            logger.error(f"Erreur scan USB : {e}")
    
    def _on_usb_scan_done(self, path: str, threats: list):
        """Affiche le résultat du scan USB."""
        if threats:
            message = (f"Clé USB {path}\n"
                       f"{len(threats)} menace(s) détectée(s)")
            kind = "error"
            
            Notification(
                self.root,
                title="⚠️ Menaces sur la clé USB",
                message=message + "\nCliquez pour voir les menaces.",
                kind="error",
                duration=15000,
                on_click=lambda: self._navigate("threats")
            )
            
            self.statusbar.set_status(
                f"🚨 {len(threats)} menace(s) sur {path}", "error"
            )
            
            # Enregistre une alerte
            try:
                from mageni_core.management.database import Database
                db = Database()
                db.add_alert(
                    alert_type="USB_THREATS_FOUND",
                    severity="HIGH",
                    source="usb",
                    target=path,
                    pid=0,
                    description=f"{len(threats)} menace(s) détectée(s) sur la clé"
                )
            except Exception:
                pass
        else:
            Notification(
                self.root,
                title="✅ Clé USB analysée",
                message=f"{path}\nAucune menace détectée.",
                kind="success",
                duration=5000
            )
            
            self.statusbar.set_status(
                f"✅ Clé {path} saine", "success"
            )
    
    def stop_usb_monitor(self):
        """Arrête la surveillance USB."""
        if self.usb_monitor:
            self.usb_monitor.stop()
            logger.info("Surveillance USB arrêtée")

    def start_realtime_protection(self):
        """Démarre la protection temps réel en arrière-plan."""
        if self.realtime_enabled:
            return
        
        try:
            from mageni_core.engine.scanner import Scanner
            scanner = Scanner()
            scanner.initialize()
            
            self.protector = RealtimeProtector(
                scanner=scanner,
                on_threat=self._on_realtime_threat
            )
            
            if self.protector.start():
                self.realtime_enabled = True
                self.statusbar.set_status("Protection temps réel active", "success")
                logger.info("🛡️ Protection temps réel démarrée")
        except Exception as e:
            logger.error(f"Erreur démarrage protection temps réel : {e}")
            self.statusbar.set_status("Erreur protection temps réel", "error")

    # ========================================================================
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
                message=description + "\n\nVérifiez immédiatement vos fichiers.",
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

    # ========================================================================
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

    def run(self):
        """Lance l'application."""
        # Intercepte la fermeture de la fenêtre
        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close)
        
        # Démarre la protection temps réel
        self.root.after(1000, self.start_realtime_protection)
        
        # Démarre la surveillance USB
        self.root.after(1500, self.start_usb_monitor)

        # Démarre la surveillance ransomware
        self.root.after(2000, self.start_ransomware_monitor)

        # Tente de se connecter au service IPC
        self.root.after(3000, self.connect_to_service)
        
        # Démarre le systray
        self.root.after(2000, self._start_tray)
        
        self.root.mainloop()
    
    def stop_realtime_protection(self):
        """Arrête la protection temps réel."""
        if self.protector:
            self.protector.stop()
        self.realtime_enabled = False
        logger.info("Protection temps réel arrêtée")
    
    def _on_realtime_threat(self, filepath: str, result):
        """
        Appelé quand le protector détecte une menace.
        
        IMPORTANT : cette méthode est appelée depuis un thread non-UI.
        On doit utiliser `self.root.after()` pour revenir sur le thread UI.
        """
        # Retour sur le thread UI
        self.root.after(0, lambda: self._show_threat_notification(filepath, result))
    
    def _show_threat_notification(self, filepath: str, result):
        """
        Affiche la notification de menace.
        
        ⚡ IMPORTANT : l'auto-quarantaine est faite dans un THREAD séparé
        pour ne PAS bloquer l'interface Tkinter.
        """
        import os
        import threading
        
        # Notification IMMÉDIATE (avant l'action auto)
        self.statusbar.set_status(
            f"🚨 Menace détectée : {os.path.basename(filepath)}",
            "error"
        )
        
        # Lance l'analyse + auto-quarantaine en arrière-plan
        def process_in_background():
            try:
                from mageni_core.protection.auto_actions import AutoActions
                from mageni_core.management.database import Database
                
                # Prend la menace la plus grave
                worst = max(result.threats,
                            key=lambda t: {"CRITICAL":4, "HIGH":3, "MEDIUM":2, "LOW":1}.get(t.threat_level, 0))
                
                # === 1. Auto-quarantaine ===
                auto_result = None
                actions = AutoActions()
                if actions.should_auto_quarantine(worst.threat_level, filepath):
                    logger.info(f"⏳ Auto-quarantaine en cours : {filepath}")
                    ok, msg = actions.auto_quarantine(
                        filepath,
                        worst.threat_level,
                        worst.malware_name,
                        worst.description
                    )
                    auto_result = (ok, msg, worst.threat_level)
                    logger.info(f"✅ Auto-quarantaine terminée : {ok}")
                
                # === 2. Enregistre UNE SEULE alerte dans la DB ===
                try:
                    db = Database()
                    rules = [t.malware_name for t in result.threats]
                    rules_str = ", ".join(rules[:3])
                    if len(rules) > 3:
                        rules_str += f" (+{len(rules)-3} autres)"
                    
                    db.add_alert(
                        alert_type="REALTIME_THREAT",
                        severity=worst.threat_level,
                        source="realtime",
                        target=filepath,
                        pid=0,
                        description=f"{rules_str} (score={result.score})"
                    )
                except Exception as e:
                    logger.error(f"❌ Erreur sauvegarde menace : {e}")
                
                # === 3. Retour au thread UI pour la notification ===
                self.root.after(0, lambda: self._show_final_notification(
                    filepath, result, auto_result
                ))
            
            except Exception as e:
                logger.exception("Erreur traitement menace")
                self.root.after(0, lambda: self.statusbar.set_status(
                    f"❌ Erreur traitement : {e}", "error"
                ))
        
        threading.Thread(target=process_in_background, daemon=True).start()
    
    def _show_final_notification(self, filepath, result, auto_result):
        """Affiche la notification finale (dans le thread UI)."""
        import os
        
        if auto_result and auto_result[0]:
            # Auto-quarantaine réussie
            Notification(
                self.root,
                title="🛡️ Menace neutralisée",
                message=f"{os.path.basename(filepath)}\n"
                        f"Niveau : {auto_result[2]}\n"
                        f"Mis en quarantaine automatiquement.",
                kind="success",
                duration=8000,
                on_click=lambda: self._navigate("quarantine")
            )
            self.statusbar.set_status(
                f"🛡️ Menace {auto_result[2]} neutralisée : {os.path.basename(filepath)}",
                "success"
            )
        
        elif auto_result and not auto_result[0]:
            # Auto-quarantaine échouée
            Notification(
                self.root,
                title="⚠️ Menace non neutralisée",
                message=f"{os.path.basename(filepath)}\n"
                        f"Échec automatique : {auto_result[1]}\n"
                        f"Action manuelle requise.",
                kind="warning",
                duration=10000,
                on_click=lambda: self._navigate("threats")
            )
            self.statusbar.set_status(
                f"⚠️ Action manuelle requise : {os.path.basename(filepath)}",
                "warning"
            )
        
        else:
            # Pas d'action auto
            Notification(
                self.root,
                title="Menace détectée",
                message=f"{os.path.basename(filepath)}\n"
                        f"Verdict : {result.verdict.value} | "
                        f"Score : {result.score}\n"
                        f"Cliquez pour agir.",
                kind="error",
                duration=10000,
                on_click=lambda: self._navigate("threats")
            )
            self.statusbar.set_status(
                f"🚨 Menace : {os.path.basename(filepath)}",
                "error"
            )
        
        # Rafraîchit la statusbar (nb d'alertes mis à jour)
        self._update_status_stats()
        logger.debug(f"🔍 Statusbar rafraîchie")
    
    def _start_tray(self):
        """Démarre l'icône systray."""
        self.tray = MageniTray(
            on_open=self._show_window,
            on_quick_scan=lambda: self._run_scan_from_tray("quick"),
            on_full_scan=lambda: self._run_scan_from_tray("full"),
            on_update=lambda: self._show_view("update"),
            on_toggle_realtime=self._toggle_realtime,
            on_quit=self._quit_app
        )
        
        if self.tray.is_available:
            self.tray.start()
            self.tray.set_realtime_state(self.realtime_enabled)
        else:
            logger.info("Systray non disponible, fonctionnement normal")
    
    def _show_window(self):
        """Restaure et focus la fenêtre principale."""
        def do_show():
            try:
                self.root.deiconify()      # Restaure
                self.root.lift()           # Met au premier plan
                self.root.focus_force()    # Donne le focus
            except Exception as e:
                logger.error(f"Erreur show window : {e}")
        
        # Depuis un thread -> retour sur le thread UI
        self.root.after(0, do_show)
    
    def _run_scan_from_tray(self, scan_type: str):
        """Lance un scan depuis le systray."""
        def do_scan():
            self._show_window()
            self._show_view("scan")
            # Petite pause pour que la vue soit chargée
            self.root.after(500, lambda: self._trigger_scan(scan_type))
        
        self.root.after(0, do_scan)
    
    def _trigger_scan(self, scan_type: str):
        """Déclenche un scan depuis l'app."""
        scan_view = self.views.get("scan")
        if scan_view is None:
            return
        
        if scan_type == "quick":
            scan_view._start_quick_scan()
        elif scan_type == "full":
            scan_view._start_full_scan()
    
    def _toggle_realtime(self):
        """Bascule la protection temps réel."""
        def do_toggle():
            if self.realtime_enabled:
                self.stop_realtime_protection()
                if self.tray:
                    self.tray.set_realtime_state(False)
                self.statusbar.set_status("Protection temps réel désactivée", "warning")
            else:
                self.start_realtime_protection()
                if self.tray:
                    self.tray.set_realtime_state(True)
                self.statusbar.set_status("Protection temps réel active", "success")
        
        self.root.after(0, do_toggle)

    def _on_settings_saved(self):
        """
        Appelé quand les paramètres sont sauvegardés.

        Si l'IA a été activée/désactivée, il faut recréer le protecteur
        temps réel pour qu'il utilise le nouveau scanner.
        """
        logger.info("🔄 Paramètres sauvegardés, rechargement de la protection temps réel...")

        was_enabled = self.realtime_enabled
        if was_enabled:
            self.stop_realtime_protection()

        if was_enabled:
            self.root.after(500, self.start_realtime_protection)

        self._update_status_stats()
    
    def _on_window_close(self):
        """
        Appelé quand on clique sur le X de la fenêtre.
        
        On minimise dans le systray au lieu de quitter.
        """
        if self.tray and self.tray.is_available:
            try:
                self.root.withdraw()  # Cache la fenêtre
                self.tray.notify(
                    "Mageni continue de tourner",
                    "Cliquez sur l'icône pour rouvrir"
                )
                logger.info("Fenêtre minimisée dans le systray")
            except Exception as e:
                logger.error(f"Erreur minimisation : {e}")
                self._quit_app()
        else:
            self._quit_app()
    
    def _quit_app(self):
        """Quitte proprement l'application."""
        logger.info("Fermeture de Mageni...")
        
        # Arrête la protection temps réel
        self.stop_realtime_protection()

        # Arrête la surveillance USB
        self.stop_usb_monitor()

        # Arrête la surveillance ransomware
        self.stop_ransomware_monitor()

        # Déconnecte du service IPC
        self.disconnect_from_service()
        
        # Arrête le systray
        if self.tray:
            self.tray.stop()
        
        # Détruit la fenêtre
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass


def run_app():
    """Point d'entrée."""
    app = MageniApp()
    app.run()


if __name__ == "__main__":
    run_app()
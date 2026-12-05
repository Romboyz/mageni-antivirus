"""
Vue de surveillance des processus (analyse comportementale).
"""

import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_core.monitoring.behavior_monitor import BehaviorMonitor
from mageni_core.utils.logger import get_logger

logger = get_logger()


class ProcessesView(tk.Frame):
    """Vue des processus actifs."""
    
    def __init__(self, parent, on_status: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        
        self.monitor = BehaviorMonitor(on_alert=self._on_behavior_alert)
        self._alerts: list = []
        
        self._build()
        # Refresh initial (une seule fois)
        self.after(500, self._refresh_processes)
        self._auto_refresh_id = None
    
    def _build(self):
        # En-tête
        header = tk.Frame(self, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        left = tk.Frame(header, bg=Colors.BG_PRIMARY)
        left.pack(side="left")
        
        tk.Label(
            left, text="🔬 Processus actifs",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L, anchor="w"
        ).pack(anchor="w")
        
        self.subtitle = tk.Label(
            left, text="Surveillance comportementale des processus",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY, anchor="w"
        )
        self.subtitle.pack(anchor="w", pady=(4, 0))
        
        # Boutons droite
        btns = tk.Frame(header, bg=Colors.BG_PRIMARY)
        btns.pack(side="right")
        
        self.toggle_btn = tk.Button(
            btns, text="▶️  Démarrer surveillance",
            bg=Colors.SUCCESS, fg=Colors.TEXT,
            activebackground="#3d9140", activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._toggle_monitor
        )
        self.toggle_btn.pack(side="left", padx=(0, 6))
        
        tk.Button(
            btns, text="🔄 Rafraîchir",
            bg=Colors.ACCENT, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._refresh_processes
        ).pack(side="left")
        
        # Zone principale : tableau processus (haut) + alertes (bas)
        self._build_processes_table()
        self._build_alerts_table()
    
    def _build_processes_table(self):
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="both", expand=True, padx=Sizes.PADDING_XL, pady=Sizes.PADDING)
        
        # Titre + indicateur
        title_frame = tk.Frame(section, bg=Colors.BG_PRIMARY)
        title_frame.pack(fill="x", pady=(0, Sizes.PADDING_S))
        
        tk.Label(
            title_frame, text="📊 Top 20 processus (par CPU)",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_S, anchor="w"
        ).pack(side="left")
        
        # Indicateur de dernier refresh
        self.refresh_info = tk.Label(
            title_frame, text="",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.SMALL, anchor="e"
        )
        self.refresh_info.pack(side="right")
        
        frame = tk.Frame(section, bg=Colors.BG_SECONDARY,
                          highlightthickness=1, highlightbackground=Colors.BORDER)
        frame.pack(fill="both", expand=True)
        
        columns = ("pid", "name", "cpu", "mem", "conn", "path")
        self.proc_tree = ttk.Treeview(frame, columns=columns, show="headings",
                                        style="Mageni.Treeview", height=8)
        
        self.proc_tree.heading("pid", text="PID")
        self.proc_tree.heading("name", text="Nom")
        self.proc_tree.heading("cpu", text="CPU %")
        self.proc_tree.heading("mem", text="RAM (MB)")
        self.proc_tree.heading("conn", text="Connexions")
        self.proc_tree.heading("path", text="Chemin")
        
        self.proc_tree.column("pid", width=70, anchor="center")
        self.proc_tree.column("name", width=200, anchor="w")
        self.proc_tree.column("cpu", width=80, anchor="center")
        self.proc_tree.column("mem", width=90, anchor="e")
        self.proc_tree.column("conn", width=90, anchor="center")
        self.proc_tree.column("path", width=350, anchor="w")
        
        self.proc_tree.pack(side="left", fill="both", expand=True, padx=2, pady=2)
        
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.proc_tree.yview,
                            style="Mageni.Vertical.TScrollbar")
        sb.pack(side="right", fill="y")
        self.proc_tree.configure(yscrollcommand=sb.set)
        
        self.proc_tree.tag_configure("high_cpu", foreground=Colors.WARNING)
        self.proc_tree.tag_configure("suspicious", foreground=Colors.DANGER)
    
    def _build_alerts_table(self):
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING_L))
        
        tk.Label(
            section, text="🚨 Alertes comportementales",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_S, anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING_S))
        
        frame = tk.Frame(section, bg=Colors.BG_SECONDARY,
                          highlightthickness=1, highlightbackground=Colors.BORDER)
        frame.pack(fill="x")
        
        columns = ("time", "severity", "type", "pid", "name", "desc")
        self.alerts_tree = ttk.Treeview(frame, columns=columns, show="headings",
                                          style="Mageni.Treeview", height=5)
        
        self.alerts_tree.heading("time", text="Heure")
        self.alerts_tree.heading("severity", text="Sévérité")
        self.alerts_tree.heading("type", text="Type")
        self.alerts_tree.heading("pid", text="PID")
        self.alerts_tree.heading("name", text="Processus")
        self.alerts_tree.heading("desc", text="Description")
        
        self.alerts_tree.column("time", width=80, anchor="center")
        self.alerts_tree.column("severity", width=90, anchor="center")
        self.alerts_tree.column("type", width=150, anchor="w")
        self.alerts_tree.column("pid", width=70, anchor="center")
        self.alerts_tree.column("name", width=150, anchor="w")
        self.alerts_tree.column("desc", width=400, anchor="w")
        
        self.alerts_tree.pack(side="left", fill="x", expand=True, padx=2, pady=2)
        
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.alerts_tree.yview,
                            style="Mageni.Vertical.TScrollbar")
        sb.pack(side="right", fill="y")
        self.alerts_tree.configure(yscrollcommand=sb.set)
        
        self.alerts_tree.tag_configure("critical", foreground=Colors.DANGER)
        self.alerts_tree.tag_configure("high", foreground=Colors.DANGER)
        self.alerts_tree.tag_configure("medium", foreground=Colors.WARNING)
        self.alerts_tree.tag_configure("low", foreground=Colors.INFO)
        
        # Double-clic = tuer le processus
        self.alerts_tree.bind("<Double-1>", self._on_alert_double_click)
        self.proc_tree.bind("<Double-1>", self._on_proc_double_click)

    def destroy(self):
        """Nettoyage à la destruction de la vue."""
        if self._auto_refresh_id:
            try:
                self.after_cancel(self._auto_refresh_id)
            except Exception:
                pass
        super().destroy()
    
    # ========================================================================
    # ACTIONS
    # ========================================================================
    
    def _toggle_monitor(self):
        """Démarre ou arrête la surveillance."""
        if self.monitor.is_running():
            self.monitor.stop()
            self.toggle_btn.configure(
                text="▶️  Démarrer surveillance",
                bg=Colors.SUCCESS,
                activebackground="#3d9140"
            )
            self.on_status("Surveillance comportementale arrêtée", "info")
        else:
            self.monitor.start()
            self.toggle_btn.configure(
                text="⏹️  Arrêter surveillance",
                bg=Colors.DANGER,
                activebackground=Colors.DANGER_HOVER
            )
            self.on_status("Surveillance comportementale active", "success")
    
    def _refresh_processes(self):
        """Rafraîchit le tableau des processus."""
        for item in self.proc_tree.get_children():
            self.proc_tree.delete(item)
        
        try:
            # Initialise les compteurs CPU (nécessaire pour avoir des vraies valeurs)
            self.monitor.prime_cpu_counters()
            
            # Petite pause pour que psutil calcule les deltas
            # (dans le thread UI, on utilise after pour ne pas bloquer)
            self.after(150, self._do_refresh_processes)
        except Exception as e:
            logger.error(f"Erreur prime processus : {e}")

    def _do_refresh_processes(self):
        """Fait le refresh après le prime."""
        try:
            procs = self.monitor.get_current_processes(limit=20)
            
            for p in procs:
                tag = ()
                if p["cpu_percent"] > 50:
                    tag = ("high_cpu",)
                
                self.proc_tree.insert(
                    "", "end",
                    values=(
                        p["pid"],
                        p["name"][:40],
                        f"{p['cpu_percent']:.1f}",
                        f"{p['memory_mb']:.1f}",
                        p["connections"],
                        p["exe"][:80] if p["exe"] else ""
                    ),
                    tags=tag
                )
            
            from datetime import datetime
            now_str = datetime.now().strftime("%H:%M:%S")
            
            self.subtitle.configure(text=f"{len(procs)} processus affichés")
            self.refresh_info.configure(text=f"Dernier refresh : {now_str}")
            logger.info(f"📊 {len(procs)} processus affichés à {now_str}")
        except Exception as e:
            logger.error(f"Erreur refresh processus : {e}")
    
    def _on_behavior_alert(self, alert):
        """Appelé quand une alerte est détectée."""
        # Sauvegarde
        self._alerts.append(alert)
        
        # Ajoute au tableau (depuis le thread UI)
        def add_alert():
            tag = alert.severity.lower()
            self.alerts_tree.insert(
                "", "end",
                values=(
                    alert.detected_at.strftime("%H:%M:%S"),
                    alert.severity,
                    alert.alert_type,
                    alert.pid,
                    alert.name[:30],
                    alert.description[:80]
                ),
                tags=(tag,)
            )
            # Scroll en bas
            children = self.alerts_tree.get_children()
            if children:
                self.alerts_tree.see(children[-1])
        
        try:
            self.after(0, add_alert)
        except Exception:
            pass
        
        # Notifie
        try:
            self.on_status(f"🚨 {alert.alert_type} : {alert.name}", "error")
        except Exception:
            pass
    
    def _on_proc_double_click(self, event):
        """Double-clic sur un processus → proposer de le tuer."""
        sel = self.proc_tree.selection()
        if not sel:
            return
        values = self.proc_tree.item(sel[0], "values")
        pid = int(values[0])
        name = values[1]
        
        # Vérifie que le PID est toujours valide et correspond au même nom
        import psutil
        try:
            proc = psutil.Process(pid)
            if proc.name().lower() != name.lower():
                messagebox.showwarning(
                    "Processus changé",
                    f"Le processus {pid} n'est plus '{name}'.\n"
                    "Rafraîchissez la liste."
                )
                self._refresh_processes()
                return
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            messagebox.showinfo(
                "Processus terminé",
                f"Le processus {pid} n'existe plus."
            )
            self._refresh_processes()
            return

        if pid in (0, 4):
            messagebox.showinfo(
                "Processus système",
                f"'{name}' est un processus système critique.\n"
                "Il ne peut pas être terminé."
            )
            return
        
        if not messagebox.askyesno(
            "Terminer le processus ?",
            f"Terminer le processus {name} (PID {pid}) ?"
        ):
            return
        
        if self.monitor.kill_process(pid):
            self.on_status(f"Processus {name} terminé", "success")
            self._refresh_processes()
        else:
            messagebox.showerror(
                "Erreur",
                f"Impossible de terminer {name}.\n"
                "Essayez de lancer Mageni en administrateur."
            )
    
    def _on_alert_double_click(self, event):
        """Double-clic sur une alerte → proposer de tuer le processus."""
        sel = self.alerts_tree.selection()
        if not sel:
            return
        values = self.alerts_tree.item(sel[0], "values")
        try:
            pid = int(values[3])
        except ValueError:
            return
        name = values[4]
        
        if not messagebox.askyesno(
            "Terminer le processus ?",
            f"Terminer le processus suspect {name} (PID {pid}) ?"
        ):
            return
        
        if pid in (0, 4):
            messagebox.showinfo(
                "Processus système",
                f"'{name}' est un processus système critique.\n"
                "Il ne peut pas être terminé."
            )
            return
        
        if self.monitor.kill_process(pid):
            self.on_status(f"Processus suspect {name} terminé", "success")
            self._refresh_processes()
        else:
            messagebox.showerror(
                "Erreur",
                f"Impossible de terminer {name}.\n\n"
                "Cause possible : droits insuffisants.\n"
                "Essayez de lancer Mageni en administrateur."
            )
    def refresh(self):
        """Appelé quand on change de vue."""
        self._refresh_processes()
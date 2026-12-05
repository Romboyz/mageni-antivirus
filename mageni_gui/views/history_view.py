"""
Vue de l'historique des analyses.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_core.management.history_manager import HistoryManager
from mageni_core.utils.logger import get_logger

logger = get_logger()


class HistoryView(tk.Frame):
    """Vue de l'historique."""
    
    def __init__(self, parent, on_status: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        
        self.manager = HistoryManager()
        
        self._build()
        self.refresh()
    
    def _build(self):
        """Construit l'interface."""
        # En-tête
        header = tk.Frame(self, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        left = tk.Frame(header, bg=Colors.BG_PRIMARY)
        left.pack(side="left")
        
        tk.Label(
            left, text="📜 Historique",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L,
            anchor="w"
        ).pack(anchor="w")
        
        self.subtitle = tk.Label(
            left, text="",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY,
            anchor="w"
        )
        self.subtitle.pack(anchor="w", pady=(4, 0))
        
        # Bouton refresh
        tk.Button(
            header, text="🔄 Rafraîchir",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self.refresh
        ).pack(side="right")
        
        # Tableau
        self._build_table()
        
        # Actions
        self._build_actions()
    
    def _build_table(self):
        """Tableau des scans."""
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="both", expand=True, padx=Sizes.PADDING_XL, pady=Sizes.PADDING)
        
        table_frame = tk.Frame(section, bg=Colors.BG_SECONDARY,
                                highlightthickness=1,
                                highlightbackground=Colors.BORDER)
        table_frame.pack(fill="both", expand=True)
        
        columns = ("id", "date", "type", "files", "threats", "duration", "status")
        self.tree = ttk.Treeview(
            table_frame, columns=columns, show="headings",
            style="Mageni.Treeview"
        )
        
        headers = {
            "id": ("#", 50, "center"),
            "date": ("Date", 150, "center"),
            "type": ("Type", 100, "center"),
            "files": ("Fichiers", 100, "center"),
            "threats": ("Menaces", 100, "center"),
            "duration": ("Durée", 100, "center"),
            "status": ("Statut", 120, "center"),
        }
        for col, (label, width, anchor) in headers.items():
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor=anchor)
        
        self.tree.pack(side="left", fill="both", expand=True, padx=2, pady=2)
        
        sb = ttk.Scrollbar(table_frame, orient="vertical",
                            command=self.tree.yview,
                            style="Mageni.Vertical.TScrollbar")
        sb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        
        # Tags
        self.tree.tag_configure("threats", foreground=Colors.WARNING)
        self.tree.tag_configure("clean", foreground=Colors.SUCCESS)
        self.tree.tag_configure("running", foreground=Colors.INFO)
        
        # Double-clic pour voir le rapport
        self.tree.bind("<Double-1>", self._on_double_click)
    
    def _build_actions(self):
        """Boutons d'action."""
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING_L))
        
        tk.Button(
            section, text="📋 Voir le rapport",
            bg=Colors.ACCENT, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=10, cursor="hand2",
            command=self._show_report
        ).pack(side="left", padx=(0, Sizes.PADDING_S))
        
        tk.Button(
            section, text="📊 Rapport global",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=10, cursor="hand2",
            command=self._show_global_report
        ).pack(side="left")
    
    def _format_duration(self, seconds) -> str:
        if not seconds:
            return "-"
        if seconds < 60:
            return f"{seconds:.1f}s"
        return f"{int(seconds//60)}m {seconds%60:.0f}s"
    
    def _format_date(self, iso: str) -> str:
        try:
            return datetime.fromisoformat(iso).strftime("%d/%m/%Y %H:%M")
        except Exception:
            return iso[:16] if iso else "-"
    
    def _get_selected_scan_id(self):
        """Récupère l'ID du scan sélectionné."""
        sel = self.tree.selection()
        if not sel:
            return None
        values = self.tree.item(sel[0], "values")
        try:
            return int(values[0])
        except (ValueError, IndexError):
            return None
    
    def _show_report(self):
        """Affiche le rapport d'un scan."""
        scan_id = self._get_selected_scan_id()
        if scan_id is None:
            messagebox.showinfo("Info", "Sélectionnez un scan dans la liste.")
            return
        
        report = self.manager.generate_report(scan_id)
        self._show_text_window(f"Rapport du scan #{scan_id}", report)
    
    def _show_global_report(self):
        """Affiche le rapport global."""
        report = self.manager.generate_global_report()
        self._show_text_window("Rapport global", report)
    
    def _show_text_window(self, title: str, text: str):
        """Ouvre une fenêtre avec du texte."""
        win = tk.Toplevel(self)
        win.title(title)
        win.geometry("800x600")
        win.configure(bg=Colors.BG_PRIMARY)
        
        # Text avec scrollbar
        frame = tk.Frame(win, bg=Colors.BG_PRIMARY)
        frame.pack(fill="both", expand=True, padx=Sizes.PADDING, pady=Sizes.PADDING)
        
        txt = tk.Text(
            frame, bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.MONO, relief="flat", bd=0,
            wrap="word", padx=Sizes.PADDING, pady=Sizes.PADDING
        )
        txt.pack(side="left", fill="both", expand=True)
        
        sb = ttk.Scrollbar(frame, orient="vertical", command=txt.yview,
                            style="Mageni.Vertical.TScrollbar")
        sb.pack(side="right", fill="y")
        txt.configure(yscrollcommand=sb.set)
        
        txt.insert("1.0", text)
        txt.configure(state="disabled")
        
        # Bouton fermer
        tk.Button(
            win, text="Fermer",
            bg=Colors.ACCENT, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING_L, pady=8, cursor="hand2",
            command=win.destroy
        ).pack(pady=(0, Sizes.PADDING))
    
    def _on_double_click(self, event):
        """Double-clic = afficher le rapport."""
        self._show_report()
    
    def refresh(self):
        """Recharge l'historique."""
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        scans = self.manager.get_scans(limit=100)
        
        for s in scans:
            threats = s.get("threats_found", 0)
            tag = "threats" if threats > 0 else "clean"
            if s.get("status") == "RUNNING":
                tag = "running"
            
            self.tree.insert(
                "", "end",
                values=(
                    s.get("id", "?"),
                    self._format_date(s.get("started_at", "")),
                    s.get("scan_type", "?"),
                    s.get("files_scanned", 0),
                    threats,
                    self._format_duration(s.get("duration_seconds")),
                    s.get("status", "?")
                ),
                tags=(tag,)
            )
        
        self.subtitle.configure(text=f"{len(scans)} analyse(s) dans l'historique")
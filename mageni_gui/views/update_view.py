"""
Vue des mises à jour.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_core.updater.signature_updater import SignatureUpdater
from mageni_core.updater.rules_updater import RulesUpdater
from mageni_core.utils.logger import get_logger

logger = get_logger()


class UpdateView(tk.Frame):
    """Vue des mises à jour."""
    
    def __init__(self, parent, on_status: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        
        self.sig_updater = SignatureUpdater()
        self.rules_updater = RulesUpdater()
        
        self._build()
        self.refresh()
    
    def _build(self):
        """Construit l'interface."""
        header = tk.Frame(self, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        tk.Label(
            header, text="🔄 Mises à jour",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L, anchor="w"
        ).pack(anchor="w")
        
        tk.Label(
            header, text="Maintenez vos signatures et règles à jour pour une protection optimale",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY, anchor="w"
        ).pack(anchor="w", pady=(4, 0))
        
        # Contenu : 2 cartes
        content = tk.Frame(self, bg=Colors.BG_PRIMARY)
        content.pack(fill="both", expand=True, padx=Sizes.PADDING_XL, pady=Sizes.PADDING)
        content.grid_columnconfigure(0, weight=1)
        content.grid_columnconfigure(1, weight=1)
        
        self._build_signature_card(content, 0)
        self._build_rules_card(content, 1)
    
    def _build_signature_card(self, parent, col):
        """Carte des signatures."""
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1,
                         highlightbackground=Colors.BORDER)
        card.grid(row=0, column=col, padx=(0, 6), sticky="nsew")
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="both", expand=True, padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        tk.Label(
            inner, text="🦠 Signatures de malwares",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M, anchor="w"
        ).pack(anchor="w")
        
        tk.Label(
            inner, text="Base de données des malwares connus",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY_S, anchor="w"
        ).pack(anchor="w", pady=(4, Sizes.PADDING))
        
        # Info
        info_frame = tk.Frame(inner, bg=Colors.BG_TERTIARY)
        info_frame.pack(fill="x", pady=(0, Sizes.PADDING))
        
        self.sig_count_label = tk.Label(
            info_frame, text="Signatures : ...",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            font=Fonts.BODY, anchor="w"
        )
        self.sig_count_label.pack(anchor="w", padx=Sizes.PADDING, pady=(Sizes.PADDING_S, 2))
        
        self.sig_date_label = tk.Label(
            info_frame, text="Dernière MAJ : ...",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT_MUTED,
            font=Fonts.SMALL, anchor="w"
        )
        self.sig_date_label.pack(anchor="w", padx=Sizes.PADDING, pady=(0, Sizes.PADDING_S))
        
        # Boutons
        btn_frame = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        btn_frame.pack(fill="x")
        
        self.sig_update_btn = tk.Button(
            btn_frame, text="⬇️  Télécharger",
            bg=Colors.ACCENT, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._update_signatures
        )
        self.sig_update_btn.pack(side="left", padx=(0, 4))
        
        tk.Button(
            btn_frame, text="📂 Local",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._update_signatures_local
        ).pack(side="left")
    
    def _build_rules_card(self, parent, col):
        """Carte des règles."""
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1,
                         highlightbackground=Colors.BORDER)
        card.grid(row=0, column=col, padx=(6, 0), sticky="nsew")
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="both", expand=True, padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        tk.Label(
            inner, text="📏 Règles heuristiques",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M, anchor="w"
        ).pack(anchor="w")
        
        tk.Label(
            inner, text="Règles de détection comportementale",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY_S, anchor="w"
        ).pack(anchor="w", pady=(4, Sizes.PADDING))
        
        # Info
        info_frame = tk.Frame(inner, bg=Colors.BG_TERTIARY)
        info_frame.pack(fill="x", pady=(0, Sizes.PADDING))
        
        self.rules_count_label = tk.Label(
            info_frame, text="Règles : ...",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            font=Fonts.BODY, anchor="w"
        )
        self.rules_count_label.pack(anchor="w", padx=Sizes.PADDING, pady=(Sizes.PADDING_S, 2))
        
        self.rules_date_label = tk.Label(
            info_frame, text="Dernière MAJ : ...",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT_MUTED,
            font=Fonts.SMALL, anchor="w"
        )
        self.rules_date_label.pack(anchor="w", padx=Sizes.PADDING, pady=(0, Sizes.PADDING_S))
        
        # Boutons
        btn_frame = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        btn_frame.pack(fill="x")
        
        self.rules_update_btn = tk.Button(
            btn_frame, text="⬇️  Télécharger",
            bg=Colors.ACCENT, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._update_rules
        )
        self.rules_update_btn.pack(side="left", padx=(0, 4))
        
        tk.Button(
            btn_frame, text="📂 Local",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._update_rules_local
        ).pack(side="left")
    
    # ========================================================================
    # ACTIONS
    # ========================================================================
    
    def _update_signatures(self):
        """Met à jour les signatures depuis Internet."""
        if not messagebox.askyesno("Confirmation", 
                                     "Télécharger les nouvelles signatures ?"):
            return
        
        self._disable_buttons()
        self.on_status("Téléchargement des signatures...", "info")
        
        def task():
            try:
                success, msg = self.sig_updater.download_signatures()
                self.after(0, lambda: self._on_update_done(success, msg))
            except Exception as e:
                self.after(0, lambda: self._on_update_done(False, str(e)))
        
        threading.Thread(target=task, daemon=True).start()
    
    def _update_signatures_local(self):
        """Met à jour les signatures depuis un fichier local."""
        path = filedialog.askopenfilename(
            title="Choisir un fichier de signatures",
            filetypes=[("Texte", "*.txt"), ("Tous", "*.*")]
        )
        if not path:
            return
        
        self._disable_buttons()
        self.on_status("Mise à jour locale des signatures...", "info")
        
        def task():
            try:
                success, msg = self.sig_updater.update_from_local_file(path)
                self.after(0, lambda: self._on_update_done(success, msg))
            except Exception as e:
                self.after(0, lambda: self._on_update_done(False, str(e)))
        
        threading.Thread(target=task, daemon=True).start()
    
    def _update_rules(self):
        """Met à jour les règles depuis Internet."""
        if not messagebox.askyesno("Confirmation",
                                     "Télécharger les nouvelles règles ?"):
            return
        
        self._disable_buttons()
        self.on_status("Téléchargement des règles...", "info")
        
        def task():
            try:
                success, msg = self.rules_updater.download_rules()
                self.after(0, lambda: self._on_update_done(success, msg))
            except Exception as e:
                self.after(0, lambda: self._on_update_done(False, str(e)))
        
        threading.Thread(target=task, daemon=True).start()
    
    def _update_rules_local(self):
        """Met à jour les règles depuis un fichier local."""
        path = filedialog.askopenfilename(
            title="Choisir un fichier de règles",
            filetypes=[("JSON", "*.json"), ("Tous", "*.*")]
        )
        if not path:
            return
        
        self._disable_buttons()
        self.on_status("Mise à jour locale des règles...", "info")
        
        def task():
            try:
                success, msg = self.rules_updater.update_from_local_file(path)
                self.after(0, lambda: self._on_update_done(success, msg))
            except Exception as e:
                self.after(0, lambda: self._on_update_done(False, str(e)))
        
        threading.Thread(target=task, daemon=True).start()
    
    def _on_update_done(self, success: bool, msg: str):
        """Callback de fin de mise à jour."""
        self._enable_buttons()
        if success:
            self.on_status(msg, "success")
            messagebox.showinfo("Succès", msg)
        else:
            self.on_status(msg, "error")
            messagebox.showerror("Erreur", msg)
        self.refresh()
    
    def _disable_buttons(self):
        for btn in (self.sig_update_btn, self.rules_update_btn):
            btn.configure(state="disabled")
    
    def _enable_buttons(self):
        for btn in (self.sig_update_btn, self.rules_update_btn):
            btn.configure(state="normal")
    
    # ========================================================================
    # RAFRAÎCHISSEMENT
    # ========================================================================
    
    def refresh(self):
        """Recharge les versions locales."""
        # Signatures
        try:
            version = self.sig_updater.get_local_version()
            self.sig_count_label.configure(
                text=f"Signatures : {version.get('signatures_count', 0)}"
            )
            last = version.get("last_updated", "")
            if last:
                try:
                    from datetime import datetime
                    dt = datetime.fromisoformat(last)
                    last = dt.strftime("%d/%m/%Y %H:%M")
                except Exception:
                    pass
            self.sig_date_label.configure(text=f"Dernière MAJ : {last or 'Jamais'}")
        except Exception as e:
            logger.error(f"Erreur refresh signatures : {e}")
        
        # Règles
        try:
            version = self.rules_updater.get_local_version()
            self.rules_count_label.configure(
                text=f"Règles : {version.get('rules_count', 0)}"
            )
            last = version.get("last_updated", "")
            if last:
                try:
                    from datetime import datetime
                    dt = datetime.fromisoformat(last)
                    last = dt.strftime("%d/%m/%Y %H:%M")
                except Exception:
                    pass
            self.rules_date_label.configure(text=f"Dernière MAJ : {last or 'Jamais'}")
        except Exception as e:
            logger.error(f"Erreur refresh règles : {e}")
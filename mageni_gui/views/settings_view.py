"""
Vue des paramètres.
"""

import tkinter as tk
from tkinter import ttk, messagebox

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_gui.verses import VERSES
from mageni_core.management.database import Database
from mageni_core.utils.logger import get_logger

logger = get_logger()


class SettingsView(tk.Frame):
    """Vue des paramètres."""
    
    def __init__(self, parent, on_status: callable = None, on_settings_saved: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        self.on_settings_saved = on_settings_saved or (lambda: None)
        
        self.db = Database()
        
        self._build()
        self.refresh()
    
    def _build(self):
        """Construit l'interface."""
        # Scrollable frame
        canvas = tk.Canvas(self, bg=Colors.BG_PRIMARY, highlightthickness=0)
        canvas.pack(side="left", fill="both", expand=True)
        
        sb = ttk.Scrollbar(self, orient="vertical", command=canvas.yview,
                            style="Mageni.Vertical.TScrollbar")
        sb.pack(side="right", fill="y")
        canvas.configure(yscrollcommand=sb.set)
        
        inner = tk.Frame(canvas, bg=Colors.BG_PRIMARY)
        canvas.create_window((0, 0), window=inner, anchor="nw")
        
        def on_configure(event):
            canvas.configure(scrollregion=canvas.bbox("all"))
        inner.bind("<Configure>", on_configure)
        
        # Bind molette souris
        def on_mousewheel(event):
            canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        canvas.bind_all("<MouseWheel>", on_mousewheel)
        
        # Contenu
        content = inner
        
        # En-tête
        header = tk.Frame(content, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        tk.Label(
            header, text="⚙️  Paramètres",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L, anchor="w"
        ).pack(anchor="w")
        
        tk.Label(
            header, text="Configurez Mageni selon vos préférences",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY, anchor="w"
        ).pack(anchor="w", pady=(4, 0))
        
        # Sections
        self._build_protection_section(content)
        self._build_ai_section(content)   # ⚠️ NOUVEAU
        self._build_general_section(content)
        self._build_verses_section(content)
        self._build_about_section(content)
        
        # Bouton sauvegarder
        save_frame = tk.Frame(content, bg=Colors.BG_PRIMARY)
        save_frame.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING, Sizes.PADDING_XL))
        
        tk.Button(
            save_frame, text="💾  Sauvegarder",
            bg=Colors.ACCENT, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON_L, relief="flat", bd=0,
            padx=Sizes.PADDING_XL, pady=12, cursor="hand2",
            command=self._save_settings
        ).pack(side="right")
    
    def _section_title(self, parent, text: str) -> tk.Frame:
        """Crée un titre de section."""
        frame = tk.Frame(parent, bg=Colors.BG_PRIMARY)
        frame.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING, Sizes.PADDING_S))
        tk.Label(
            frame, text=text,
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M, anchor="w"
        ).pack(anchor="w")
        return frame
    
    def _build_general_section(self, parent):
        """Section générale."""
        self._section_title(parent, "🔧 Général")
        
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1,
                         highlightbackground=Colors.BORDER)
        card.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        # Nom d'utilisateur
        row = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        row.pack(fill="x", pady=Sizes.PADDING_S)
        
        tk.Label(
            row, text="Nom :",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.BODY, width=20, anchor="w"
        ).pack(side="left")
        
        self.name_entry = tk.Entry(
            row, bg=Colors.BG_INPUT, fg=Colors.TEXT,
            insertbackground=Colors.TEXT,
            font=Fonts.BODY, relief="flat", bd=0
        )
        self.name_entry.pack(side="left", fill="x", expand=True, ipady=6)
        
        # Langue
        row = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        row.pack(fill="x", pady=Sizes.PADDING_S)
        
        tk.Label(
            row, text="Langue :",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.BODY, width=20, anchor="w"
        ).pack(side="left")
        
        tk.Label(
            row, text="Français",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY
        ).pack(side="left")

        # Cache
        row = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        row.pack(fill="x", pady=Sizes.PADDING_S)
        
        tk.Label(
            row, text="Cache de scan :",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.BODY, width=20, anchor="w"
        ).pack(side="left")
        
        tk.Button(
            row, text="🗑️  Vider le cache",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=6, cursor="hand2",
            command=self._clear_cache
        ).pack(side="left")

    def _build_protection_section(self, parent):
        """Section protection automatique."""
        self._section_title(parent, "🛡️  Protection automatique")
        
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1, highlightbackground=Colors.BORDER)
        card.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        # Description
        tk.Label(
            inner,
            text="Définit comment Mageni réagit automatiquement aux menaces.",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY,
            font=Fonts.BODY_S, wraplength=700, justify="left", anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        # Mode auto
        mode_frame = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        mode_frame.pack(fill="x", pady=Sizes.PADDING_S)
        
        tk.Label(
            mode_frame, text="Mode :",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.BODY, width=20, anchor="w"
        ).pack(side="left")
        
        self.mode_var = tk.StringVar(value="balanced")
        modes = [
            ("strict", "Strict — CRITICAL + HIGH + MEDIUM"),
            ("balanced", "Équilibré — CRITICAL + HIGH (recommandé)"),
            ("manual", "Manuel — toujours demander"),
        ]
        for value, label in modes:
            tk.Radiobutton(
                mode_frame, text=label, variable=self.mode_var, value=value,
                bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
                activebackground=Colors.BG_SECONDARY,
                activeforeground=Colors.ACCENT,
                selectcolor=Colors.BG_INPUT,
                font=Fonts.BODY_S,
                relief="flat", bd=0
            ).pack(anchor="w", padx=(Sizes.PADDING_L, 0))
        
        # Terminate before
        self.terminate_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            inner, text="Terminer les processus avant quarantaine",
            variable=self.terminate_var,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            activebackground=Colors.BG_SECONDARY,
            selectcolor=Colors.BG_INPUT,
            font=Fonts.BODY_S,
            relief="flat", bd=0
        ).pack(anchor="w", pady=Sizes.PADDING_S)
        
        # Block by rename
        self.block_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            inner, text="Bloquer par renommage (.infected) avant quarantaine",
            variable=self.block_var,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            activebackground=Colors.BG_SECONDARY,
            selectcolor=Colors.BG_INPUT,
            font=Fonts.BODY_S,
            relief="flat", bd=0
        ).pack(anchor="w", pady=Sizes.PADDING_S)

    def _build_ai_section(self, parent):
        """Section IA locale."""
        self._section_title(parent, "🤖  Intelligence Artificielle locale")
        
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1, highlightbackground=Colors.BORDER)
        card.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        tk.Label(
            inner,
            text="L'IA détecte les menaces INCONNUES (sans signature).\n"
                 "Elle n'est appelée que si les signatures et l'heuristique n'ont rien trouvé.",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY,
            font=Fonts.BODY_S, wraplength=700, justify="left", anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        # Statut
        try:
            from mageni_core.engine.ai_detector import AIDetector
            ai = AIDetector()
            available = ai.is_available()
            loaded = ai.load_model() if available else False
            
            if loaded:
                status = "✅ Modèle chargé et prêt"
                color = Colors.SUCCESS
            elif available:
                status = "⚠️ scikit-learn OK mais aucun modèle entraîné"
                color = Colors.WARNING
            else:
                status = "❌ scikit-learn non installé"
                color = Colors.DANGER
        except Exception as e:
            status = f"❌ Erreur : {e}"
            color = Colors.DANGER
        
        tk.Label(
            inner, text=status,
            bg=Colors.BG_SECONDARY, fg=color,
            font=Fonts.BODY, anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        # Boutons
        btn_frame = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        btn_frame.pack(fill="x")
        
        tk.Button(
            btn_frame, text="🎓 Entraîner maintenant",
            bg=Colors.ACCENT, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._train_ai
        ).pack(side="left", padx=(0, 6))
        
        tk.Button(
            btn_frame, text="📊 Voir les statistiques IA",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._show_ai_stats
        ).pack(side="left")
    
    def _train_ai(self):
        """Lance l'entraînement de l'IA."""
        if not messagebox.askyesno(
            "Entraînement IA",
            "Lancer l'entraînement ?\n\n"
            "Cela peut prendre 30 secondes.\n"
            "Le modèle sera sauvegardé automatiquement."
        ):
            return
        
        def train_thread():
            try:
                import subprocess
                result = subprocess.run(
                    ["python", "scripts/train_ai.py"],
                    capture_output=True, text=True, timeout=120
                )
                
                if result.returncode == 0:
                    self.after(0, lambda: self.on_status("IA entraînée", "success"))
                    self.after(0, lambda: messagebox.showinfo(
                        "Succès",
                        "Modèle IA entraîné avec succès !\n\n"
                        "Redémarrez Mageni pour l'utiliser."
                    ))
                else:
                    self.after(0, lambda: messagebox.showerror(
                        "Erreur", result.stderr[:500]
                    ))
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Erreur", str(e)))
        
        self.on_status("Entraînement IA en cours...", "info")
        import threading
        threading.Thread(target=train_thread, daemon=True).start()
    
    def _show_ai_stats(self):
        """Affiche les stats IA."""
        try:
            from mageni_core.engine.ai_detector import AIDetector
            ai = AIDetector()
            ai.load_model()
            stats = ai.get_statistics()
            
            msg = "\n".join(f"{k:15} : {v}" for k, v in stats.items())
            messagebox.showinfo("Statistiques IA", msg)
        except Exception as e:
            messagebox.showerror("Erreur", str(e))

    def _clear_cache(self):
        """Vide le cache de scan."""
        if not messagebox.askyesno(
            "Confirmation",
            "Vider le cache ?\n\n"
            "Les prochains scans seront plus lents\n"
            "mais complètement à jour."
        ):
            return
        
        try:
            from mageni_core.utils.scan_cache import ScanCache
            cache = ScanCache()
            count = cache.clear()
            self.on_status(f"Cache vidé : {count} entrées", "success")
            messagebox.showinfo("Succès", f"{count} entrées supprimées.")
        except Exception as e:
            messagebox.showerror("Erreur", str(e))
    
    def _build_ai_section(self, parent):
        """Section IA locale (désactivée par défaut pour sécurité)."""
        self._section_title(parent, "🤖  Intelligence Artificielle locale")

        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1, highlightbackground=Colors.BORDER)
        card.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))

        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)

        # Avertissement clair
        tk.Label(
            inner,
            text="⚠️  ATTENTION : le modèle IA actuel est un prototype entraîné\n"
                 "sur des données synthétiques. Il génère des FAUX POSITIFS\n"
                 "massifs (PDF, images, documents...).\n\n"
                 "Laissez cette option DÉSACTIVÉE jusqu'à la migration vers\n"
                 "un modèle entraîné sur données réelles (EMBER/XGBoost).",
            bg=Colors.BG_SECONDARY, fg=Colors.WARNING,
            font=Fonts.BODY_S, wraplength=700, justify="left", anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))

        # Toggle
        self.ai_enabled_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            inner, text="Activer la détection par IA (déconseillé)",
            variable=self.ai_enabled_var,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            activebackground=Colors.BG_SECONDARY,
            selectcolor=Colors.BG_INPUT,
            font=Fonts.BODY,
            relief="flat", bd=0
        ).pack(anchor="w")

    def _build_verses_section(self, parent):
        """Section des versets."""
        self._section_title(parent, "✝  Verset biblique")
        
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1,
                         highlightbackground=Colors.BORDER)
        card.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        tk.Label(
            inner,
            text="Mageni affiche un verset biblique quotidien. "
                 "Vous pouvez désactiver cette option si vous le souhaitez.",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY,
            font=Fonts.BODY_S, wraplength=700, justify="left", anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        # Checkbox activer versets
        self.verses_enabled = tk.BooleanVar(value=True)
        tk.Checkbutton(
            inner, text="Afficher le verset du jour",
            variable=self.verses_enabled,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            activebackground=Colors.BG_SECONDARY,
            activeforeground=Colors.TEXT,
            selectcolor=Colors.BG_INPUT,
            font=Fonts.BODY,
            relief="flat", bd=0
        ).pack(anchor="w", pady=Sizes.PADDING_S)
        
        # Aperçu
        from mageni_gui.verses import get_daily_verse
        verse = get_daily_verse()
        
        preview = tk.Frame(inner, bg=Colors.BG_TERTIARY)
        preview.pack(fill="x", pady=(Sizes.PADDING, 0))
        
        tk.Label(
            preview, text=f"✝  \"{verse['text']}\"",
            bg=Colors.BG_TERTIARY, fg=Colors.GOLD,
            font=Fonts.VERSE, wraplength=650,
            justify="left", anchor="w"
        ).pack(anchor="w", padx=Sizes.PADDING, pady=(Sizes.PADDING, 2))
        
        tk.Label(
            preview, text=f"   — {verse['ref']}",
            bg=Colors.BG_TERTIARY, fg=Colors.GOLD_LIGHT,
            font=("Georgia", 9, "italic"), anchor="w"
        ).pack(anchor="w", padx=Sizes.PADDING, pady=(0, Sizes.PADDING))
    
    def _build_about_section(self, parent):
        """Section à propos."""
        self._section_title(parent, "ℹ️  À propos")
        
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1,
                         highlightbackground=Colors.BORDER)
        card.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        info = [
            ("Application", "Mageni Antivirus"),
            ("Version", "1.0.0"),
            ("Développé avec", "Python 3 + Tkinter"),
            ("Mission", "Protéger avec foi et rigueur"),
        ]
        
        for label, value in info:
            row = tk.Frame(inner, bg=Colors.BG_SECONDARY)
            row.pack(fill="x", pady=2)
            
            tk.Label(
                row, text=f"{label} :",
                bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
                font=Fonts.BODY_S, width=20, anchor="w"
            ).pack(side="left")
            
            tk.Label(
                row, text=value,
                bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
                font=Fonts.BODY_S, anchor="w"
            ).pack(side="left")
        
        # Verset de remerciement
        tk.Frame(inner, bg=Colors.GOLD, height=1).pack(
            fill="x", pady=(Sizes.PADDING, Sizes.PADDING_S)
        )
        
        tk.Label(
            inner,
            text="\"Que tout ce que vous faites soit fait avec amour.\" — 1 Corinthiens 16:14",
            bg=Colors.BG_SECONDARY, fg=Colors.GOLD,
            font=Fonts.VERSE, wraplength=700, justify="center"
        ).pack(pady=(0, Sizes.PADDING_S))
    
    # ========================================================================
    # SAUVEGARDE
    # ========================================================================
    
    def _save_settings(self):
        """Sauvegarde les paramètres."""
        try:
            self.db.set_setting("username", self.name_entry.get())
            self.db.set_setting("verses_enabled", 
                                 "1" if self.verses_enabled.get() else "0")
            self.db.set_setting("ai_enabled",
                                 "1" if self.ai_enabled_var.get() else "0")

            # Nouveaux settings
            self.db.set_setting("auto_quarantine_mode", self.mode_var.get())
            self.db.set_setting("terminate_before_quarantine",
                                 "1" if self.terminate_var.get() else "0")
            self.db.set_setting("block_by_rename",
                                 "1" if self.block_var.get() else "0")
            
            self.on_status("Paramètres sauvegardés", "success")
            messagebox.showinfo("Succès", "Paramètres sauvegardés avec succès.")
        except Exception as e:
            messagebox.showerror("Erreur", f"Impossible de sauvegarder : {e}")
    
    def refresh(self):
        """Recharge les paramètres depuis la base."""
        try:
            name = self.db.get_setting("username", "")
            self.name_entry.delete(0, "end")
            self.name_entry.insert(0, name)
            
            verses = self.db.get_setting("verses_enabled", "1")
            self.verses_enabled.set(verses == "1")
            
            # IA
            self.ai_enabled_var.set(self.db.get_setting("ai_enabled", "0") == "1")

            # Protection
            self.mode_var.set(self.db.get_setting("auto_quarantine_mode", "balanced"))
            self.terminate_var.set(self.db.get_setting("terminate_before_quarantine", "1") == "1")
            self.block_var.set(self.db.get_setting("block_by_rename", "1") == "1")
        except Exception as e:
            logger.error(f"Erreur refresh settings : {e}")
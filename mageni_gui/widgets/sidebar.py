"""
Menu latéral de navigation.
"""

import tkinter as tk
from typing import Callable, Dict

from mageni_gui.theme import Colors, Fonts, Sizes


class Sidebar(tk.Frame):
    """
    Menu latéral avec les boutons de navigation.
    """
    
    def __init__(self, parent, on_navigate: Callable[[str], None]):
        """
        Initialise le menu latéral.
        
        Args:
            parent: Widget parent
            on_navigate: Callback appelé lors de la navigation
        """
        super().__init__(parent, bg=Colors.BG_SECONDARY,
                          width=Sizes.SIDEBAR_WIDTH)
        self.pack_propagate(False)
        
        self.on_navigate = on_navigate
        self.buttons: Dict[str, tk.Button] = {}
        self.current_page = None
        
        self._build()
    
    def _build(self):
        """Construit le menu."""
        # --- Logo / Titre ---
        header = tk.Frame(self, bg=Colors.BG_SECONDARY, height=80)
        header.pack(fill="x", pady=(Sizes.PADDING_L, 0))
        header.pack_propagate(False)
        
        tk.Label(
            header, text="🛡️  MAGENI",
            bg=Colors.BG_SECONDARY, fg=Colors.ACCENT,
            font=("Segoe UI", 16, "bold")
        ).pack(expand=True)
        
        tk.Label(
            header, text="Antivirus",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=Fonts.SMALL
        ).pack()
        
        # --- Séparateur ---
        tk.Frame(self, bg=Colors.BORDER, height=1).pack(
            fill="x", padx=Sizes.PADDING, pady=Sizes.PADDING
        )
        
        # --- Boutons de navigation ---
        nav_items = [
            ("home", "🏠  Accueil"),
            ("scan", "🔍  Analyse"),
            ("processes", "🔬  Processus"),
            ("threats", "🚨  Menaces"),
            ("quarantine", "🔒  Quarantaine"),
            ("history", "📜  Historique"),
            ("update", "🔄  Mises à jour"),
            ("help", "📖  Aide"),
            ("settings", "⚙️   Paramètres"),
        ]
        
        for key, label in nav_items:
            self._create_button(key, label)
        
        # --- Pied de page (spirituel discret) ---
        self._create_footer()
    
    def _create_button(self, key: str, label: str):
        """Crée un bouton de navigation."""
        btn = tk.Button(
            self, text=label,
            bg=Colors.BG_SECONDARY,
            fg=Colors.TEXT_SECONDARY,
            activebackground=Colors.BG_TERTIARY,
            activeforeground=Colors.ACCENT,
            font=Fonts.BODY_L,
            anchor="w",
            relief="flat",
            bd=0,
            padx=Sizes.PADDING_L,
            pady=12,
            cursor="hand2",
            command=lambda k=key: self._navigate(k)
        )
        btn.pack(fill="x")
        
        # Effets hover
        btn.bind("<Enter>", lambda e, b=btn: self._on_hover(b, True))
        btn.bind("<Leave>", lambda e, b=btn: self._on_hover(b, False))
        
        self.buttons[key] = btn
    
    def _on_hover(self, button: tk.Button, entering: bool):
        """Effet de survol."""
        # Ne change pas si c'est le bouton actif
        for key, btn in self.buttons.items():
            if btn == button and key == self.current_page:
                return
        
        if entering:
            button.configure(bg=Colors.BG_TERTIARY,
                              fg=Colors.TEXT)
        else:
            button.configure(bg=Colors.BG_SECONDARY,
                              fg=Colors.TEXT_SECONDARY)
    
    def _create_footer(self):
        """Pied de page avec élément spirituel discret."""
        footer = tk.Frame(self, bg=Colors.BG_SECONDARY)
        footer.pack(side="bottom", fill="x", pady=Sizes.PADDING)
        
        tk.Frame(footer, bg=Colors.BORDER, height=1).pack(
            fill="x", padx=Sizes.PADDING, pady=(0, Sizes.PADDING)
        )
        
        tk.Label(
            footer, text="✝",
            bg=Colors.BG_SECONDARY, fg=Colors.GOLD,
            font=("Segoe UI", 14)
        ).pack()
        
        tk.Label(
            footer, text="Avec foi et rigueur",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=Fonts.SMALL
        ).pack()
        
        tk.Label(
            footer, text="v1.0.0",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=("Segoe UI", 8)
        ).pack(pady=(4, 0))
    
    def _navigate(self, key: str):
        """Change la page active."""
        self.current_page = key
        
        # Met à jour l'apparence des boutons
        for k, btn in self.buttons.items():
            if k == key:
                btn.configure(bg=Colors.BG_TERTIARY,
                               fg=Colors.ACCENT)
            else:
                btn.configure(bg=Colors.BG_SECONDARY,
                               fg=Colors.TEXT_SECONDARY)
        
        # Appelle le callback
        self.on_navigate(key)
    
    def set_active(self, key: str):
        """Définit la page active (sans déclencher le callback)."""
        self.current_page = key
        for k, btn in self.buttons.items():
            if k == key:
                btn.configure(bg=Colors.BG_TERTIARY,
                               fg=Colors.ACCENT)
            else:
                btn.configure(bg=Colors.BG_SECONDARY,
                               fg=Colors.TEXT_SECONDARY)
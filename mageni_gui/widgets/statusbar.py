"""
Barre de statut en bas de fenêtre.
"""

import tkinter as tk
from mageni_gui.theme import Colors, Fonts, Sizes


class StatusBar(tk.Frame):
    """Barre de statut."""
    
    def __init__(self, parent):
        super().__init__(parent, bg=Colors.BG_SECONDARY,
                          height=Sizes.STATUSBAR_HEIGHT)
        # ⚠️ On garde pack_propagate(False) pour la hauteur fixe
        # mais on s'assure que les labels ont assez de place
        self.pack_propagate(False)
        
        self._build()
    
    def _build(self):
        """Construit la barre."""
        # Stats (droite) — pack AVANT le status pour s'assurer
        # qu'il a toujours sa place réservée
        self.stats_label = tk.Label(
            self, text="",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=Fonts.SMALL,
            anchor="e"
        )
        self.stats_label.pack(side="right", padx=Sizes.PADDING)
        
        # Statut principal (gauche)
        self.status_label = tk.Label(
            self, text="✅ Prêt",
            bg=Colors.BG_SECONDARY, fg=Colors.SUCCESS,
            font=Fonts.SMALL,
            anchor="w"
        )
        self.status_label.pack(side="left", fill="x", expand=True,
                                padx=Sizes.PADDING)
    
    def set_status(self, message: str, kind: str = "info"):
        """Change le message de statut."""
        colors = {
            'success': Colors.SUCCESS,
            'error': Colors.DANGER,
            'warning': Colors.WARNING,
            'info': Colors.INFO,
        }
        icons = {
            'success': '✅',
            'error': '❌',
            'warning': '⚠️',
            'info': 'ℹ️',
        }
        
        color = colors.get(kind, Colors.TEXT)
        icon = icons.get(kind, 'ℹ️')
        
        self.status_label.configure(
            text=f"{icon} {message}",
            fg=color
        )
    
    def set_stats(self, text: str):
        """Change les statistiques affichées."""
        self.stats_label.configure(text=text)
        # Force le rafraîchissement visuel
        self.stats_label.update_idletasks()
        self.update_idletasks()
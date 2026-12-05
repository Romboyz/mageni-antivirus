"""
Barre supérieure avec le verset du jour.
"""

import tkinter as tk
from datetime import datetime

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_gui.verses import get_daily_verse


class TopBar(tk.Frame):
    """
    Barre supérieure avec titre et verset biblique.
    """
    
    def __init__(self, parent, title: str = "Accueil"):
        """
        Initialise la barre.
        
        Args:
            parent: Widget parent
            title: Titre de la page actuelle
        """
        super().__init__(parent, bg=Colors.BG_SECONDARY,
                          height=Sizes.TOPBAR_HEIGHT)
        self.pack_propagate(False)
        
        self._title = title
        self._build()
    
    def _build(self):
        """Construit la barre."""
        # --- Côté gauche : Titre de la page ---
        left = tk.Frame(self, bg=Colors.BG_SECONDARY)
        left.pack(side="left", fill="y", padx=Sizes.PADDING_L)
        
        self.title_label = tk.Label(
            left, text=self._title,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L
        )
        self.title_label.pack(side="left", pady=Sizes.PADDING)
        
        # --- Côté droit : Verset du jour ---
        right = tk.Frame(self, bg=Colors.BG_SECONDARY)
        right.pack(side="right", fill="y", padx=Sizes.PADDING_L)
        
        # Petit cadre pour le verset
        verse_frame = tk.Frame(right, bg=Colors.BG_SECONDARY)
        verse_frame.pack(side="right", pady=Sizes.PADDING)
        
        verse = get_daily_verse()
        
        # Texte du verset (tronqué si trop long)
        text = verse['text']
        if len(text) > 80:
            text = text[:77] + "..."
        
        tk.Label(
            verse_frame, text=f"📖 \"{text}\"",
            bg=Colors.BG_SECONDARY, fg=Colors.GOLD,
            font=Fonts.VERSE
        ).pack(anchor="e")
        
        tk.Label(
            verse_frame, text=f"— {verse['ref']}",
            bg=Colors.BG_SECONDARY, fg=Colors.GOLD_LIGHT,
            font=("Georgia", 9, "italic")
        ).pack(anchor="e")
    
    def set_title(self, title: str):
        """Change le titre de la page."""
        self.title_label.configure(text=title)
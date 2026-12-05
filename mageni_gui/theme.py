"""
Thème visuel de Mageni Antivirus.

Centralise toutes les couleurs, polices et styles.
Permet de changer le thème en un seul endroit.
"""

import tkinter as tk
from tkinter import ttk


# ============================================================================
# PALETTE DE COULEURS
# ============================================================================

class Colors:
    """Palette de couleurs professionnelle."""
    
    # Fonds
    BG_PRIMARY = "#1a1d29"      # Fond principal (bleu nuit)
    BG_SECONDARY = "#252936"    # Fond secondaire
    BG_TERTIARY = "#2f3444"     # Fond tertiaire (hover, cards)
    BG_INPUT = "#1e2230"        # Fond des champs
    
    # Accents
    ACCENT = "#4a90e2"          # Bleu principal
    ACCENT_HOVER = "#5ba0f2"
    ACCENT_DARK = "#3a7bc8"
    
    # Spirituel (or discret)
    GOLD = "#c9a227"            # Or pour le verset
    GOLD_LIGHT = "#ddb849"
    
    # Sémantique
    SUCCESS = "#4caf50"
    DANGER = "#e74c3c"
    DANGER_HOVER = "#f75c4c"
    WARNING = "#f39c12"
    INFO = "#3498db"
    
    # Textes
    TEXT = "#e8e8e8"
    TEXT_SECONDARY = "#a0a4b0"
    TEXT_MUTED = "#6b7080"
    TEXT_DARK = "#1a1d29"
    
    # Bordures
    BORDER = "#353a4a"
    BORDER_LIGHT = "#40465a"


# ============================================================================
# POLICES
# ============================================================================

class Fonts:
    """Polices utilisées dans l'application."""
    
    # Famille principale
    FAMILY = "Segoe UI"  # Police Windows moderne
    
    # Titres
    TITLE_XL = (FAMILY, 24, "bold")
    TITLE_L = (FAMILY, 18, "bold")
    TITLE_M = (FAMILY, 14, "bold")
    TITLE_S = (FAMILY, 12, "bold")
    
    # Corps
    BODY_L = (FAMILY, 12)
    BODY = (FAMILY, 11)
    BODY_S = (FAMILY, 10)
    SMALL = (FAMILY, 9)
    
    # Spéciaux
    VERSE = ("Georgia", 10, "italic")   # Pour le verset (police à empattement)
    MONO = ("Consolas", 10)              # Pour le code/logs
    BUTTON = (FAMILY, 10, "bold")
    BUTTON_L = (FAMILY, 12, "bold")


# ============================================================================
# DIMENSIONS
# ============================================================================

class Sizes:
    """Dimensions standards."""
    
    WINDOW_MIN_WIDTH = 1100
    WINDOW_MIN_HEIGHT = 700
    WINDOW_DEFAULT_WIDTH = 1280
    WINDOW_DEFAULT_HEIGHT = 800
    
    SIDEBAR_WIDTH = 220
    TOPBAR_HEIGHT = 70
    STATUSBAR_HEIGHT = 30
    
    PADDING_S = 8
    PADDING = 16
    PADDING_L = 24
    PADDING_XL = 32
    
    RADIUS = 8  # Coins arrondis (simulés)


# ============================================================================
# APPLICATION DU THÈME
# ============================================================================

def apply_theme(root: tk.Tk) -> None:
    """
    Applique le thème sombre à une fenêtre Tkinter.
    
    Args:
        root: Fenêtre racine Tkinter
    """
    root.configure(bg=Colors.BG_PRIMARY)
    
    # Crée un style ttk personnalisé
    style = ttk.Style(root)
    
    # Utilise le thème 'clam' comme base (plus personnalisable que 'vista')
    try:
        style.theme_use('clam')
    except tk.TclError:
        pass
    
    # --- Boutons ---
    style.configure(
        "Mageni.TButton",
        background=Colors.ACCENT,
        foreground=Colors.TEXT,
        borderwidth=0,
        focuscolor="none",
        padding=(20, 10),
        font=Fonts.BUTTON
    )
    style.map(
        "Mageni.TButton",
        background=[("active", Colors.ACCENT_HOVER),
                    ("pressed", Colors.ACCENT_DARK)]
    )
    
    # --- Bouton danger ---
    style.configure(
        "Danger.TButton",
        background=Colors.DANGER,
        foreground=Colors.TEXT,
        borderwidth=0,
        focuscolor="none",
        padding=(20, 10),
        font=Fonts.BUTTON
    )
    style.map(
        "Danger.TButton",
        background=[("active", Colors.DANGER_HOVER)]
    )
    
    # --- Bouton secondaire ---
    style.configure(
        "Secondary.TButton",
        background=Colors.BG_TERTIARY,
        foreground=Colors.TEXT,
        borderwidth=0,
        focuscolor="none",
        padding=(20, 10),
        font=Fonts.BUTTON
    )
    style.map(
        "Secondary.TButton",
        background=[("active", Colors.BORDER_LIGHT)]
    )
    
    # --- Entry (champs texte) ---
    style.configure(
        "Mageni.TEntry",
        fieldbackground=Colors.BG_INPUT,
        foreground=Colors.TEXT,
        borderwidth=0,
        insertcolor=Colors.TEXT,
        padding=8
    )
    
    # --- Treeview (tableaux) ---
    style.configure(
        "Mageni.Treeview",
        background=Colors.BG_SECONDARY,
        foreground=Colors.TEXT,
        fieldbackground=Colors.BG_SECONDARY,
        borderwidth=0,
        rowheight=28,
        font=Fonts.BODY
    )
    style.configure(
        "Mageni.Treeview.Heading",
        background=Colors.BG_TERTIARY,
        foreground=Colors.TEXT,
        borderwidth=0,
        font=Fonts.TITLE_S
    )
    style.map(
        "Mageni.Treeview",
        background=[("selected", Colors.ACCENT)],
        foreground=[("selected", Colors.TEXT)]
    )
    style.map(
        "Mageni.Treeview.Heading",
        background=[("active", Colors.BORDER_LIGHT)]
    )
    
    # --- Scrollbar ---
    style.configure(
        "Mageni.Vertical.TScrollbar",
        background=Colors.BG_TERTIARY,
        troughcolor=Colors.BG_SECONDARY,
        borderwidth=0,
        arrowsize=14
    )
    style.map(
        "Mageni.Vertical.TScrollbar",
        background=[("active", Colors.BORDER_LIGHT)]
    )
    
    # --- Progressbar ---
    style.configure(
        "Mageni.Horizontal.TProgressbar",
        background=Colors.ACCENT,
        troughcolor=Colors.BG_SECONDARY,
        borderwidth=0,
        thickness=8
    )
    
    # --- Frame ---
    style.configure("Mageni.TFrame", background=Colors.BG_PRIMARY)
    style.configure("Card.TFrame", background=Colors.BG_SECONDARY)
    
    # --- Label ---
    style.configure(
        "Mageni.TLabel",
        background=Colors.BG_PRIMARY,
        foreground=Colors.TEXT
    )
    style.configure(
        "Card.TLabel",
        background=Colors.BG_SECONDARY,
        foreground=Colors.TEXT
    )
    
    return style
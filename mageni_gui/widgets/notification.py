"""
Notification popup pour Mageni.

Affiche une petite fenêtre en bas à droite de l'écran
quand un événement important survient (menace détectée, etc.).
"""

import tkinter as tk
from tkinter import font as tkfont
from typing import Optional

from mageni_gui.theme import Colors, Fonts


class Notification:
    """
    Notification popup non-bloquante.
    
    S'affiche en bas à droite de l'écran et disparaît après N secondes.
    """
    
    def __init__(self, root: tk.Tk, title: str, message: str,
                 kind: str = "info", duration: int = 5000,
                 on_click: Optional[callable] = None):
        """
        Crée une notification.
        
        Args:
            root: Fenêtre parente
            title: Titre de la notification
            message: Message principal
            kind: 'info', 'success', 'warning', 'error'
            duration: Durée en ms (0 = ne disparaît pas automatiquement)
            on_click: Callback si on clique
        """
        self.root = root
        self.duration = duration
        self.on_click = on_click
        
        # Couleur selon le type
        colors = {
            "info": (Colors.ACCENT, "ℹ️"),
            "success": (Colors.SUCCESS, "✅"),
            "warning": (Colors.WARNING, "⚠️"),
            "error": (Colors.DANGER, "🚨"),
        }
        self.accent, self.icon = colors.get(kind, (Colors.ACCENT, "ℹ️"))
        
        self._build(title, message)
        self._position()
        
        # Auto-fermeture
        if duration > 0:
            self.window.after(duration, self.close)
    
    def _build(self, title: str, message: str):
        """Construit la fenêtre."""
        self.window = tk.Toplevel(self.root)
        self.window.overrideredirect(True)  # Pas de bordure
        self.window.attributes("-topmost", True)
        self.window.configure(bg=Colors.BORDER)
        
        # Container avec bordure colorée à gauche
        container = tk.Frame(self.window, bg=Colors.BG_SECONDARY)
        container.pack(fill="both", expand=True, padx=(4, 0), pady=1)
        
        # Barre colorée à gauche
        tk.Frame(self.window, bg=self.accent, width=4).pack(
            side="left", fill="y"
        )
        
        # Contenu
        inner = tk.Frame(container, bg=Colors.BG_SECONDARY)
        inner.pack(fill="both", expand=True, padx=16, pady=12)
        
        # En-tête : icône + titre + bouton fermer
        header = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        header.pack(fill="x")
        
        tk.Label(
            header, text=f"{self.icon}  {title}",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=("Segoe UI", 11, "bold"),
            anchor="w"
        ).pack(side="left")
        
        close_btn = tk.Label(
            header, text="✕",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=("Segoe UI", 10),
            cursor="hand2"
        )
        close_btn.pack(side="right")
        close_btn.bind("<Button-1>", lambda e: self.close())
        
        # Message
        tk.Label(
            inner, text=message,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY,
            font=("Segoe UI", 9),
            wraplength=320, justify="left", anchor="w"
        ).pack(fill="x", pady=(6, 0))
        
        # Bind clic global
        if self.on_click:
            for widget in [container, inner, header]:
                widget.bind("<Button-1>", self._handle_click)
    
    def _position(self):
        """Positionne la notification en bas à droite."""
        self.window.update_idletasks()
        
        width = 360
        height = self.window.winfo_reqheight()
        
        screen_w = self.window.winfo_screenwidth()
        screen_h = self.window.winfo_screenheight()
        
        # Position : bas droite, avec marge
        x = screen_w - width - 20
        y = screen_h - height - 60  # Au-dessus de la barre des tâches
        
        self.window.geometry(f"{width}x{height}+{x}+{y}")
    
    def _handle_click(self, event):
        """Gère le clic sur la notification."""
        if self.on_click:
            self.on_click()
        self.close()
    
    def close(self):
        """Ferme la notification."""
        try:
            self.window.destroy()
        except Exception:
            pass
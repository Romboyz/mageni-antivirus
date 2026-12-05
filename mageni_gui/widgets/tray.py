"""
Icône de la barre système (systray) pour Mageni.

Affiche une icône près de l'horloge Windows avec un menu
contextuel permettant de contrôler Mageni sans ouvrir la fenêtre.

Utilise pystray (léger) + Pillow (génération de l'icône).
"""

import threading
from typing import Optional, Callable

try:
    import pystray
    from pystray import MenuItem as Item, Menu
    from PIL import Image, ImageDraw
    PYSTRAY_AVAILABLE = True
except ImportError:
    PYSTRAY_AVAILABLE = False
    pystray = None

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# GÉNÉRATION DE L'ICÔNE
# ============================================================================

def create_icon_image(size: int = 64) -> "Image.Image":
    """
    Crée l'icône Mageni (bouclier bleu avec croix dorée).
    
    Args:
        size: Taille de l'icône en pixels
    
    Returns:
        Image PIL
    """
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Couleurs
    bg_color = (74, 144, 226, 255)      # Bleu accent
    border_color = (58, 123, 200, 255)  # Bleu foncé
    gold_color = (201, 162, 39, 255)    # Or
    
    # Dessine un bouclier simplifié
    # Points du bouclier : haut-gauche, haut-droit, bas-milieu
    margin = 4
    top = margin
    mid_y = size // 2
    bottom = size - margin
    
    shield_points = [
        (margin, top),                    # haut-gauche
        (size - margin, top),             # haut-droit
        (size - margin, mid_y),           # milieu-droit
        (size // 2, bottom),              # pointe bas
        (margin, mid_y),                  # milieu-gauche
    ]
    
    draw.polygon(shield_points, fill=bg_color, outline=border_color)
    
    # Dessine une croix dorée au centre
    cross_size = size // 4
    cx, cy = size // 2, mid_y
    
    # Barre verticale
    draw.rectangle(
        [cx - 2, cy - cross_size, cx + 2, cy + cross_size],
        fill=gold_color
    )
    
    # Barre horizontale
    draw.rectangle(
        [cx - cross_size, cy - 2, cx + cross_size, cy + 2],
        fill=gold_color
    )
    
    return img


# ============================================================================
# ICÔNE SYSTRAY
# ============================================================================

class MageniTray:
    """
    Icône systray Mageni.
    
    Fournit un menu contextuel pour contrôler l'application
    sans ouvrir la fenêtre principale.
    """
    
    def __init__(self,
                 on_open: Optional[Callable] = None,
                 on_quick_scan: Optional[Callable] = None,
                 on_full_scan: Optional[Callable] = None,
                 on_update: Optional[Callable] = None,
                 on_toggle_realtime: Optional[Callable] = None,
                 on_quit: Optional[Callable] = None):
        """
        Initialise l'icône systray.
        
        Args:
            on_open: Ouvre la fenêtre principale
            on_quick_scan: Lance une analyse rapide
            on_full_scan: Lance une analyse complète
            on_update: Ouvre la vue mises à jour
            on_toggle_realtime: Active/désactive la protection temps réel
            on_quit: Quitte l'application
        """
        if not PYSTRAY_AVAILABLE:
            logger.warning("⚠️ pystray non installé, systray désactivé")
            self.icon = None
            return
        
        self.on_open = on_open
        self.on_quick_scan = on_quick_scan
        self.on_full_scan = on_full_scan
        self.on_update = on_update
        self.on_toggle_realtime = on_toggle_realtime
        self.on_quit = on_quit
        
        # État
        self._realtime_enabled = True
        self._is_scanning = False
        
        # Construit l'icône et le menu
        self._build()
        
        # Thread du systray (obligatoire : pystray bloque)
        self._thread: Optional[threading.Thread] = None
    
    def _build(self):
        """Construit l'icône et le menu."""
        image = create_icon_image(64)
        
        menu = Menu(
            Item("🔍  Ouvrir Mageni", self._safe_call(self.on_open), default=True),
            Menu.SEPARATOR,
            Item("⚡  Analyse rapide", self._safe_call(self.on_quick_scan)),
            Item("🔍  Analyse complète", self._safe_call(self.on_full_scan)),
            Menu.SEPARATOR,
            Item(
                "🛡️  Protection temps réel",
                self._toggle_realtime,
                checked=lambda item: self._realtime_enabled
            ),
            Item("🔄  Mises à jour", self._safe_call(self.on_update)),
            Menu.SEPARATOR,
            Item("❌  Quitter", self._quit),
        )
        
        self.icon = pystray.Icon(
            "mageni",
            image,
            "Mageni Antivirus",
            menu
        )
    
    def _safe_call(self, callback):
        """
        Retourne une fonction qui appelle le callback de façon sûre.
        
        pystray appelle les callbacks depuis son propre thread.
        On délègue au thread principal Tkinter si nécessaire.
        """
        def wrapper(icon=None, item=None):
            if callback is None:
                return
            try:
                # Exécute dans un thread séparé pour ne pas bloquer pystray
                threading.Thread(
                    target=self._run_callback,
                    args=(callback,),
                    daemon=True
                ).start()
            except Exception as e:
                logger.error(f"Erreur callback systray : {e}")
        return wrapper
    
    def _run_callback(self, callback):
        """Exécute le callback avec gestion d'erreur."""
        try:
            callback()
        except Exception as e:
            logger.error(f"Erreur callback systray : {e}")
    
    def _toggle_realtime(self, icon=None, item=None):
        """Bascule la protection temps réel."""
        self._realtime_enabled = not self._realtime_enabled
        if self.on_toggle_realtime:
            try:
                self.on_toggle_realtime()
            except Exception as e:
                logger.error(f"Erreur toggle temps réel : {e}")
    
    def _quit(self, icon=None, item=None):
        """Quitte l'application."""
        logger.info("Quitter depuis le systray")
        self.stop()
        if self.on_quit:
            try:
                self.on_quit()
            except Exception as e:
                logger.error(f"Erreur quit : {e}")
    
    def start(self):
        """Démarre l'icône systray dans un thread."""
        if not PYSTRAY_AVAILABLE or self.icon is None:
            return
        
        if self._thread is not None and self._thread.is_alive():
            return
        
        self._thread = threading.Thread(
            target=self._run,
            daemon=True,
            name="MageniSystray"
        )
        self._thread.start()
        logger.info("🎯 Icône systray démarrée")
    
    def _run(self):
        """Point d'entrée du thread systray."""
        try:
            self.icon.run()
        except Exception as e:
            logger.error(f"Erreur systray : {e}")
    
    def stop(self):
        """Arrête l'icône systray."""
        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                pass
        logger.info("🎯 Icône systray arrêtée")
    
    def set_realtime_state(self, enabled: bool):
        """Met à jour l'état visuel de la protection temps réel."""
        self._realtime_enabled = enabled
        if self.icon is not None:
            try:
                self.icon.update_menu()
            except Exception:
                pass
    
    def notify(self, title: str, message: str):
        """Affiche une notification native Windows (si supporté)."""
        if self.icon is None:
            return
        try:
            self.icon.notify(message, title)
        except Exception:
            pass
    
    @property
    def is_available(self) -> bool:
        """Vérifie si le systray est disponible."""
        return PYSTRAY_AVAILABLE and self.icon is not None
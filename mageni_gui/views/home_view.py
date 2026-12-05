"""
Vue d'accueil (dashboard) de Mageni.

Affiche :
- Message d'accueil
- Statistiques globales (scans, menaces, quarantaine)
- Actions rapides
- État du système
"""

import tkinter as tk
from tkinter import ttk
from datetime import datetime
from typing import Callable

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_gui.verses import get_welcome_message, get_daily_verse
from mageni_core.management.history_manager import HistoryManager
from mageni_core.management.database import Database
from mageni_core.protection.quarantine import QuarantineManager
from mageni_core.utils.logger import get_logger

logger = get_logger()


class HomeView(tk.Frame):
    """Vue d'accueil avec dashboard."""
    
    def __init__(self, parent, on_navigate: Callable[[str], None]):
        """
        Initialise la vue.
        
        Args:
            parent: Widget parent
            on_navigate: Callback pour changer de page
        """
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_navigate = on_navigate
        
        # Données (chargées à l'affichage)
        self._stats = {}
        
        self._build()
    
    def _build(self):
        """Construit l'interface."""
        # --- En-tête avec message d'accueil ---
        self._build_header()
        
        # --- Cartes de statistiques ---
        self._build_stats_cards()
        
        # --- Actions rapides ---
        self._build_quick_actions()
        
        # --- État du système ---
        self._build_system_status()
    
    def _build_header(self):
        """En-tête avec message d'accueil et verset."""
        header = tk.Frame(self, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_XL, Sizes.PADDING))
        
        # Message d'accueil
        welcome = tk.Frame(header, bg=Colors.BG_PRIMARY)
        welcome.pack(fill="x")
        
        tk.Label(
            welcome, text=get_welcome_message(),
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_XL,
            anchor="w"
        ).pack(anchor="w")
        
        # Date du jour
        date_str = datetime.now().strftime("%A %d %B %Y").capitalize()
        # Traduit en français basique
        jours = {
            "Monday": "Lundi", "Tuesday": "Mardi", "Wednesday": "Mercredi",
            "Thursday": "Jeudi", "Friday": "Vendredi",
            "Saturday": "Samedi", "Sunday": "Dimanche"
        }
        mois = {
            "January": "Janvier", "February": "Février", "March": "Mars",
            "April": "Avril", "May": "Mai", "June": "Juin",
            "July": "Juillet", "August": "Août", "September": "Septembre",
            "October": "Octobre", "November": "Novembre", "December": "Décembre"
        }
        for en, fr in {**jours, **mois}.items():
            date_str = date_str.replace(en, fr)
        
        tk.Label(
            welcome, text=date_str,
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY,
            anchor="w"
        ).pack(anchor="w", pady=(4, 0))
    
    def _build_stats_cards(self):
        """Cartes de statistiques."""
        container = tk.Frame(self, bg=Colors.BG_PRIMARY)
        container.pack(fill="x", padx=Sizes.PADDING_XL, pady=Sizes.PADDING)
        
        # Grille de 4 cartes
        for i in range(4):
            container.grid_columnconfigure(i, weight=1, uniform="card")
        
        self.stat_labels = {}
        
        # Définition des cartes
        cards = [
            ("scans", "📊", "Scans totaux", "0", Colors.ACCENT),
            ("threats", "🚨", "Menaces détectées", "0", Colors.DANGER),
            ("quarantine", "🔒", "En quarantaine", "0", Colors.WARNING),
            ("files", "📁", "Fichiers scannés", "0", Colors.SUCCESS),
        ]
        
        for i, (key, icon, label, initial, color) in enumerate(cards):
            card = self._create_stat_card(container, icon, label, initial, color)
            card.grid(row=0, column=i, padx=6, sticky="nsew")
            self.stat_labels[key] = card.value_label
    
    def _create_stat_card(self, parent, icon: str, label: str,
                           initial: str, color: str) -> tk.Frame:
        """
        Crée une carte de statistique.
        
        Retourne le frame pour accéder au value_label.
        """
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1,
                         highlightbackground=Colors.BORDER)
        
        # Padding interne
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="both", expand=True, padx=Sizes.PADDING, pady=Sizes.PADDING)
        
        # Icône + Label
        top = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        top.pack(fill="x")
        
        tk.Label(
            top, text=icon,
            bg=Colors.BG_SECONDARY, fg=color,
            font=("Segoe UI", 20)
        ).pack(side="left")
        
        tk.Label(
            top, text=label,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY,
            font=Fonts.BODY_S,
            anchor="w"
        ).pack(side="left", padx=(8, 0))
        
        # Valeur
        value_label = tk.Label(
            inner, text=initial,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=("Segoe UI", 28, "bold"),
            anchor="w"
        )
        value_label.pack(anchor="w", pady=(Sizes.PADDING_S, 0))
        
        card.value_label = value_label
        return card
    
    def _build_quick_actions(self):
        """Boutons d'action rapide."""
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        tk.Label(
            section, text="⚡ Actions rapides",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M,
            anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        buttons_frame = tk.Frame(section, bg=Colors.BG_PRIMARY)
        buttons_frame.pack(fill="x")

        # Statut USB
        self.usb_status = tk.Label(
            buttons_frame, text="",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.SMALL
        )
        
        actions = [
            ("⚡ Analyse rapide", "quick_scan", Colors.ACCENT),
            ("🔍 Analyse complète", "full_scan", Colors.BG_TERTIARY),
            ("📁 Analyser un dossier", "custom_scan", Colors.BG_TERTIARY),
            ("🔄 Mettre à jour", "update", Colors.BG_TERTIARY),
        ]
        

        # Bouton USB
        tk.Button(
            buttons_frame, text="📀 Tester clé USB",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=12, cursor="hand2",
            command=lambda: self.on_navigate("processes")
        ).pack(side="left", padx=(0, Sizes.PADDING_S))
    
    def _create_action_button(self, parent, label: str, 
                                action: str, color: str):
        """Crée un bouton d'action."""
        btn = tk.Button(
            parent, text=label,
            bg=color, fg=Colors.TEXT if color != Colors.BG_TERTIARY else Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER if color == Colors.ACCENT else Colors.BORDER_LIGHT,
            activeforeground=Colors.TEXT,
            font=Fonts.BUTTON,
            relief="flat",
            bd=0,
            padx=Sizes.PADDING,
            pady=12,
            cursor="hand2",
            command=lambda: self._on_action(action)
        )
        btn.pack(side="left", padx=(0, Sizes.PADDING_S))
    
    def _build_system_status(self):
        """Section d'état du système."""
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="both", expand=True, padx=Sizes.PADDING_XL, pady=(Sizes.PADDING, Sizes.PADDING_XL))
        
        tk.Label(
            section, text="🛡️ État de la protection",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M,
            anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        # Carte de statut
        card = tk.Frame(section, bg=Colors.BG_SECONDARY,
                         highlightthickness=1,
                         highlightbackground=Colors.BORDER)
        card.pack(fill="x")
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        # Statut principal
        status_row = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        status_row.pack(fill="x")
        
        tk.Label(
            status_row, text="●",
            bg=Colors.BG_SECONDARY, fg=Colors.SUCCESS,
            font=("Segoe UI", 16)
        ).pack(side="left")
        
        tk.Label(
            status_row, text="Protection active",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.TITLE_S
        ).pack(side="left", padx=(8, 0))
        
        self.status_message = tk.Label(
            inner, text="Signatures chargées, prêt à analyser",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY,
            font=Fonts.BODY,
            anchor="w"
        )
        self.status_message.pack(anchor="w", pady=(Sizes.PADDING_S, 0))
        
        # Verset du jour (spirituel, en bas)
        verse = get_daily_verse()
        verse_frame = tk.Frame(inner, bg=Colors.BG_SECONDARY)
        verse_frame.pack(fill="x", pady=(Sizes.PADDING_L, 0))
        
        tk.Frame(
            verse_frame, bg=Colors.GOLD, height=1, width=40
        ).pack(anchor="w", pady=(0, Sizes.PADDING_S))
        
        tk.Label(
            verse_frame, text=f"✝  \"{verse['text']}\"",
            bg=Colors.BG_SECONDARY, fg=Colors.GOLD,
            font=Fonts.VERSE,
            wraplength=800,
            justify="left",
            anchor="w"
        ).pack(anchor="w")
        
        tk.Label(
            verse_frame, text=f"   — {verse['ref']}",
            bg=Colors.BG_SECONDARY, fg=Colors.GOLD_LIGHT,
            font=("Georgia", 9, "italic"),
            anchor="w"
        ).pack(anchor="w", pady=(4, 0))
    
    def _on_action(self, action: str):
        """Gère les actions rapides."""
        if action == "quick_scan":
            self.on_navigate("scan")
            # TODO: déclencher un scan rapide
        elif action == "full_scan":
            self.on_navigate("scan")
        elif action == "custom_scan":
            self.on_navigate("scan")
        elif action == "update":
            self.on_navigate("update")
    
    def refresh(self):
        """Rafraîchit les statistiques."""
        try:
            # Charge les stats depuis la base de données
            db = Database()
            stats = db.get_statistics()
            
            # Charge la quarantaine (active uniquement)
            qm = QuarantineManager()
            q_stats = qm.get_statistics()
            
            # Récupère les stats étendues
            hm = HistoryManager(db)
            extended = hm.get_statistics()
            
            # Met à jour les labels
            # "Scans" = nb total de scans effectués
            self.stat_labels["scans"].configure(
                text=str(stats.get("total_scans", 0))
            )
            
            # "Menaces" = ALERTES (temps réel + comportemental + USB)
            # Note : on utilise total_alerts au lieu de total_threats
            # car les menaces temps réel vont dans la table alerts
            self.stat_labels["threats"].configure(
                text=str(stats.get("total_alerts", 0))
            )
            
            # "Quarantaine" = fichiers actifs
            self.stat_labels["quarantine"].configure(
                text=str(q_stats.get("active", 0))
            )
            
            # "Fichiers scannés" = total cumulé
            self.stat_labels["files"].configure(
                text=str(extended.get("total_files_scanned", 0))
            )
            
            logger.debug(
                f"📊 Dashboard rafraîchi : "
                f"{stats.get('total_scans', 0)} scans, "
                f"{stats.get('total_alerts', 0)} alertes, "
                f"{q_stats.get('active', 0)} quarantaine"
            )
            
        except Exception as e:
            logger.error(f"❌ Erreur rafraîchissement dashboard : {e}")
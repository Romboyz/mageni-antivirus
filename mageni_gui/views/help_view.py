"""
Vue d'aide et documentation.
"""

import tkinter as tk
from tkinter import ttk
import webbrowser

from mageni_gui.theme import Colors, Fonts, Sizes


# ============================================================================
# CONTENU DE L'AIDE
# ============================================================================

SECTIONS = [
    {
        "title": "🚀 Démarrage rapide",
        "content": """Mageni Antivirus protège votre ordinateur contre les menaces.

Les 3 commandes essentielles :
• Analyse rapide   : vérifie les dossiers critiques (~2 min)
• Analyse complète : vérifie tous vos disques (~1-3 h)
• Analyse personnalisée : cible un fichier ou dossier précis

La protection temps réel surveille en permanence 5 dossiers
critiques (Téléchargements, Bureau, Documents, Démarrage, Temp).
Toute nouvelle menace est détectée et signalée instantanément."""
    },
    {
        "title": "🔍 Comprendre les analyses",
        "content": """ANALYSE RAPIDE
Cible : Téléchargements, Bureau, Documents, Temp, AppData
Durée : 1-5 minutes
Idéal pour : usage quotidien

ANALYSE COMPLÈTE
Cible : tous les disques (C:\, D:\, etc.)
Durée : 1-3 heures selon la taille du disque
Idéal pour : vérification hebdomadaire

ANALYSE PERSONNALISÉE
Cible : fichier ou dossier au choix
Durée : variable
Idéal pour : vérifier une clé USB, un téléchargement suspect"""
    },
    {
        "title": "🦠 Comprendre les verdicts",
        "content": """CLEAN (✅)
Aucune menace détectée. Le fichier est sûr.

SUSPICIOUS (⚠️)
Comportement suspect mais pas de preuve formelle.
Peut être un faux positif. Vérifiez avant d'agir.

INFECTED (🚨)
Menace confirmée (signature ou score élevé).
Action recommandée : quarantaine ou suppression.

NIVEAUX DE MENACE :
• CRITICAL : très dangereux (ransomware, backdoor)
• HIGH     : dangereux (trojan, ver)
• MEDIUM   : modéré (spyware, adware)
• LOW      : faible (PUP - programmes indésirables)"""
    },
    {
        "title": "🔒 Quarantaine",
        "content": """La quarantaine isole les fichiers dangereux sans les supprimer.

Comment ça marche :
1. Le fichier est chiffré (empêche l'exécution)
2. Il est déplacé dans data/quarantine/
3. Il est renommé avec l'extension .quarantine
4. Ses métadonnées sont sauvegardées

Actions possibles :
• Restaurer  : si c'était un faux positif
• Supprimer  : suppression définitive et sécurisée

Accès rapide : double-cliquez sur une menace dans les résultats."""
    },
    {
        "title": "🗑️ Suppression sécurisée",
        "content": """La suppression sécurisée écrase le fichier avant de le supprimer,
le rendant irrécupérable par des outils de forensique.

3 méthodes disponibles :

FAST (1 passe)
• Écrasement unique avec des zéros
• Rapide, suffisant pour un usage normal

SECURE (3 passes) - RECOMMANDÉ
• Zéros + Uns + données aléatoires
• Basé sur la norme DoD 5220.22-M simplifiée

PARANOID (7 passes)
• 7 passages avec motifs variés
• Très lent mais maximal

⚠️ IRRÉVERSIBLE : aucun retour en arrière possible."""
    },
    {
        "title": "⚙️ Mises à jour",
        "content": """Les mises à jour maintiennent votre protection efficace.

Signatures (tous les jours recommandé)
• Base de données des malwares connus
• ~10 000 nouvelles signatures par mois
• Téléchargement automatique possible

Règles heuristiques (hebdomadaire)
• Règles de détection comportementale
• Amélioration continue de la détection

Accès : Menu "Mises à jour"
Deux modes : Téléchargement en ligne OU import local (fichier)."""
    },
    {
        "title": "📊 Historique et rapports",
        "content": """Mageni conserve l'historique de TOUTES vos analyses.

Consultation :
• Menu "Historique"
• Double-clic pour voir le rapport détaillé
• Bouton "Rapport global" pour la synthèse

Informations sauvegardées :
• Date, heure, durée de chaque scan
• Nombre de fichiers analysés
• Menaces détectées avec détails
• Actions effectuées

Les données sont stockées dans data/mageni.db (SQLite)."""
    },
    {
        "title": "✝ Notre mission",
        "content": """"Que tout ce que vous faites soit fait avec amour."
— 1 Corinthiens 16:14

Mageni est développé avec :
• Foi : l'humilité de reconnaître que la perfection
  n'appartient qu'à Dieu
• Rigueur : chaque ligne de code testée et vérifiée
• Amour du prochain : protéger votre système et vos données

Nous croyons que la technologie doit servir la paix
et non l'anxiété. Mageni veille pour que vous puissiez
travailler sereinement.

"L'Éternel te gardera de tout mal, il gardera ton âme."
— Psaume 121:7"""
    },
    {
        "title": "⌨️ Raccourcis clavier",
        "content": """Navigation :
• Ctrl + 1 : Accueil
• Ctrl + 2 : Analyse
• Ctrl + 3 : Quarantaine
• Ctrl + 4 : Historique
• Ctrl + 5 : Mises à jour
• Ctrl + 6 : Paramètres

Dans les tableaux :
• Double-clic : action sur l'élément
• Suppr : supprimer la sélection

Fenêtre :
• F5 : rafraîchir la vue actuelle
• Échap : fermer les dialogues
• Ctrl + Q : quitter Mageni"""
    },
    {
        "title": "❓ FAQ - Questions fréquentes",
        "content": """Q : Mageni peut-il remplacer mon antivirus commercial ?
R : Non. Mageni est un projet éducatif. Gardez votre
    antivirus principal en complément.

Q : Pourquoi certains fichiers légitimes sont détectés ?
R : L'heuristique peut générer des faux positifs.
    Vérifiez toujours avant de supprimer.

Q : Est-ce que Mageni ralentit mon PC ?
R : La protection temps réel utilise peu de ressources.
    Vous pouvez la désactiver temporairement si besoin.

Q : Où sont stockées mes données ?
R : Tout est local : data/mageni.db, data/quarantine/,
    data/logs/. Aucun envoi vers Internet.

Q : Comment restaurer un fichier en quarantaine ?
R : Menu "Quarantaine" → sélectionnez → "Restaurer"

Q : Mageni collecte-t-il mes données ?
R : Non. Aucune télémétrie, aucun envoi externe.

Q : Puis-je l'utiliser sur plusieurs PC ?
R : Oui, c'est un logiciel libre. Copiez le dossier complet."""
    },
]


# ============================================================================
# VUE
# ============================================================================

class HelpView(tk.Frame):
    """Vue d'aide et documentation."""
    
    def __init__(self, parent, on_status: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        
        self._build()
    
    def _build(self):
        """Construit l'interface."""
        # En-tête
        header = tk.Frame(self, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        tk.Label(
            header, text="📖 Aide & Documentation",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L, anchor="w"
        ).pack(anchor="w")
        
        tk.Label(
            header, text="Guide complet d'utilisation de Mageni Antivirus",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY, anchor="w"
        ).pack(anchor="w", pady=(4, 0))
        
        # Conteneur principal : sidebar (sommaire) + contenu
        main = tk.Frame(self, bg=Colors.BG_PRIMARY)
        main.pack(fill="both", expand=True, padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING_XL))
        
        # --- Sommaire (gauche) ---
        toc = tk.Frame(main, bg=Colors.BG_SECONDARY, width=250,
                        highlightthickness=1, highlightbackground=Colors.BORDER)
        toc.pack(side="left", fill="y", padx=(0, Sizes.PADDING))
        toc.pack_propagate(False)
        
        tk.Label(
            toc, text="SOMMAIRE",
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"), anchor="w"
        ).pack(fill="x", padx=Sizes.PADDING, pady=(Sizes.PADDING, Sizes.PADDING_S))
        
        # Boutons du sommaire
        self.toc_buttons = {}
        self.content_frame = None
        self.current_section = None
        
        for i, section in enumerate(SECTIONS):
            btn = tk.Button(
                toc, text=section["title"],
                bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY,
                activebackground=Colors.BG_TERTIARY,
                activeforeground=Colors.ACCENT,
                font=("Segoe UI", 10),
                anchor="w", relief="flat", bd=0,
                padx=Sizes.PADDING, pady=8,
                cursor="hand2",
                command=lambda idx=i: self._show_section(idx)
            )
            btn.pack(fill="x")
            
            btn.bind("<Enter>", lambda e, b=btn: self._hover(b, True))
            btn.bind("<Leave>", lambda e, b=btn: self._hover(b, False))
            
            self.toc_buttons[i] = btn
        
        # --- Contenu (droite) ---
        self.content_frame = tk.Frame(main, bg=Colors.BG_SECONDARY,
                                       highlightthickness=1, highlightbackground=Colors.BORDER)
        self.content_frame.pack(side="right", fill="both", expand=True)
        
        # Affiche la première section
        self._show_section(0)
    
    def _hover(self, button, entering):
        """Effet de survol."""
        for idx, btn in self.toc_buttons.items():
            if btn == button and idx == self.current_section:
                return
        if entering:
            button.configure(bg=Colors.BG_TERTIARY, fg=Colors.TEXT)
        else:
            button.configure(bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY)
    
    def _show_section(self, index: int):
        """Affiche une section dans le panneau droit."""
        self.current_section = index
        
        # Met à jour l'apparence des boutons
        for i, btn in self.toc_buttons.items():
            if i == index:
                btn.configure(bg=Colors.BG_TERTIARY, fg=Colors.ACCENT)
            else:
                btn.configure(bg=Colors.BG_SECONDARY, fg=Colors.TEXT_SECONDARY)
        
        # Vide le contenu
        for w in self.content_frame.winfo_children():
            w.destroy()
        
        section = SECTIONS[index]
        
        # Titre de la section
        tk.Label(
            self.content_frame, text=section["title"],
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M, anchor="w"
        ).pack(fill="x", padx=Sizes.PADDING_L, pady=(Sizes.PADDING_L, Sizes.PADDING_S))
        
        # Séparateur
        tk.Frame(self.content_frame, bg=Colors.BORDER, height=1).pack(
            fill="x", padx=Sizes.PADDING_L, pady=(0, Sizes.PADDING)
        )
        
        # Texte
        text_widget = tk.Text(
            self.content_frame,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=("Consolas", 10),
            wrap="word", relief="flat", bd=0,
            padx=Sizes.PADDING_L, pady=Sizes.PADDING_S,
            insertbackground=Colors.TEXT,
            cursor="arrow"
        )
        text_widget.pack(fill="both", expand=True)
        
        text_widget.insert("1.0", section["content"])
        text_widget.configure(state="disabled")
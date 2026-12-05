"""
Vue de gestion de la quarantaine.
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import os

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_core.protection.quarantine import QuarantineManager
from mageni_core.protection.remover import SecureRemover
from mageni_core.utils.logger import get_logger

logger = get_logger()


class QuarantineView(tk.Frame):
    """Vue de la quarantaine."""
    
    def __init__(self, parent, on_status: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        
        self.manager = QuarantineManager()
        
        self._build()
        self.refresh()
    
    def _build(self):
        """Construit l'interface."""
        # --- En-tête avec stats ---
        self._build_header()
        
        # --- Tableau ---
        self._build_table()
        
        # --- Boutons d'action ---
        self._build_actions()
    
    def _build_header(self):
        """En-tête."""
        header = tk.Frame(self, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        left = tk.Frame(header, bg=Colors.BG_PRIMARY)
        left.pack(side="left")
        
        tk.Label(
            left, text="🔒 Quarantaine",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L,
            anchor="w"
        ).pack(anchor="w")
        
        self.subtitle = tk.Label(
            left, text="Fichiers isolés en sécurité",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY,
            anchor="w"
        )
        self.subtitle.pack(anchor="w", pady=(4, 0))
        
        # Bouton refresh (droite)
        tk.Button(
            header, text="🔄 Rafraîchir",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT,
            activeforeground=Colors.TEXT,
            font=Fonts.BUTTON,
            relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8,
            cursor="hand2",
            command=self.refresh
        ).pack(side="right")
    
    def _build_table(self):
        """Tableau des fichiers en quarantaine."""
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="both", expand=True, padx=Sizes.PADDING_XL, pady=Sizes.PADDING)
        
        # Container avec bordure
        table_frame = tk.Frame(section, bg=Colors.BG_SECONDARY,
                                highlightthickness=1,
                                highlightbackground=Colors.BORDER)
        table_frame.pack(fill="both", expand=True)
        
        # Treeview
        columns = ("date", "name", "threat", "level", "size")
        self.tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            style="Mageni.Treeview",
            selectmode="extended"
        )
        
        self.tree.heading("date", text="Date")
        self.tree.heading("name", text="Fichier")
        self.tree.heading("threat", text="Menace")
        self.tree.heading("level", text="Niveau")
        self.tree.heading("size", text="Taille")
        
        self.tree.column("date", width=140, anchor="center")
        self.tree.column("name", width=280, anchor="w")
        self.tree.column("threat", width=200, anchor="w")
        self.tree.column("level", width=100, anchor="center")
        self.tree.column("size", width=100, anchor="e")
        
        self.tree.pack(side="left", fill="both", expand=True, padx=2, pady=2)
        
        # Scrollbar
        sb = ttk.Scrollbar(table_frame, orient="vertical",
                            command=self.tree.yview,
                            style="Mageni.Vertical.TScrollbar")
        sb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        
        # Tags de couleur
        self.tree.tag_configure("critical", foreground=Colors.DANGER)
        self.tree.tag_configure("high", foreground=Colors.DANGER)
        self.tree.tag_configure("medium", foreground=Colors.WARNING)
        self.tree.tag_configure("low", foreground=Colors.INFO)
        self.tree.tag_configure("restored", foreground=Colors.TEXT_MUTED)
    
    def _build_actions(self):
        """Boutons d'action."""
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING_L))
        
        # Bouton restaurer
        tk.Button(
            section, text="♻️  Restaurer",
            bg=Colors.SUCCESS, fg=Colors.TEXT,
            activebackground=Colors.SUCCESS, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=10, cursor="hand2",
            command=self._restore_selected
        ).pack(side="left", padx=(0, Sizes.PADDING_S))
        
        # Bouton supprimer
        tk.Button(
            section, text="🗑️  Supprimer définitivement",
            bg=Colors.DANGER, fg=Colors.TEXT,
            activebackground=Colors.DANGER_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=10, cursor="hand2",
            command=self._delete_selected
        ).pack(side="left", padx=(0, Sizes.PADDING_S))
        
        # Bouton afficher restaurés
        self.show_restored = tk.BooleanVar(value=False)
        tk.Checkbutton(
            section, text="Afficher les restaurés",
            variable=self.show_restored,
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_SECONDARY,
            activebackground=Colors.BG_PRIMARY,
            activeforeground=Colors.TEXT,
            selectcolor=Colors.BG_SECONDARY,
            font=Fonts.BODY_S,
            relief="flat", bd=0,
            command=self.refresh
        ).pack(side="right")
    
    # ========================================================================
    # ACTIONS
    # ========================================================================
    
    def _format_size(self, size_bytes: int) -> str:
        """Formate une taille."""
        for unit in ['o', 'Ko', 'Mo', 'Go']:
            if size_bytes < 1024:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024
        return f"{size_bytes:.1f} To"
    
    def _format_date(self, iso_date: str) -> str:
        """Formate une date ISO."""
        try:
            from datetime import datetime
            dt = datetime.fromisoformat(iso_date)
            return dt.strftime("%d/%m/%Y %H:%M")
        except Exception:
            return iso_date[:16]
    
    def _get_selected_ids(self) -> list:
        """Récupère les IDs des éléments sélectionnés."""
        selected = self.tree.selection()
        if not selected:
            return []
        
        ids = []
        for item in selected:
            values = self.tree.item(item, "values")
            # L'ID est stocké dans le tag "id_xxxx"
            tags = self.tree.item(item, "tags")
            for tag in tags:
                if tag.startswith("id_"):
                    ids.append(tag[3:])
                    break
        return ids
    
    def _restore_selected(self):
        """Restaure les fichiers sélectionnés."""
        ids = self._get_selected_ids()
        if not ids:
            messagebox.showinfo("Aucune sélection",
                                 "Sélectionnez un ou plusieurs fichiers.")
            return
        
        if not messagebox.askyesno(
            "Confirmation",
            f"Restaurer {len(ids)} fichier(s) ?\n\n"
            "ATTENTION : Ces fichiers sont potentiellement dangereux."
        ):
            return
        
        success = 0
        for qid in ids:
            if self.manager.restore_file(qid):
                success += 1
        
        self.on_status(f"{success}/{len(ids)} fichier(s) restauré(s)", "success")
        self.refresh()
    
    def _delete_selected(self):
        """Supprime définitivement les fichiers sélectionnés."""
        ids = self._get_selected_ids()
        if not ids:
            messagebox.showinfo("Aucune sélection",
                                 "Sélectionnez un ou plusieurs fichiers.")
            return
        
        if not messagebox.askyesno(
            "⚠️ Confirmation",
            f"Supprimer DÉFINITIVEMENT {len(ids)} fichier(s) ?\n\n"
            "Cette action est irréversible.\n"
            "Les fichiers seront écrasés avant suppression."
        ):
            return
        
        success = 0
        for qid in ids:
            if self.manager.delete_permanently(qid):
                success += 1
        
        self.on_status(f"{success}/{len(ids)} fichier(s) supprimé(s)", "success")
        self.refresh()
    
    # ========================================================================
    # RAFRAÎCHISSEMENT
    # ========================================================================
    
    def refresh(self):
        """Recharge la liste des fichiers en quarantaine."""
        logger.info("🔄 QuarantineView.refresh() appelé")
        # Vide le tableau
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        # Récupère les éléments
        show_all = self.show_restored.get()
        items = self.manager.list_quarantined()

        logger.info(f"   Items trouvés : {len(items)} (show_all={show_all})")
        for i in items:
            logger.info(f"   - {i.get('original_name')} (restored={i.get('restored')})")
        
        # Filtre
        if not show_all:
            items = [i for i in items if not i.get("restored")]
        logger.info(f"   Items après filtre : {len(items)}")
        
        # Ajoute au tableau
        for item in items:
            qid = item["id"]
            restored = item.get("restored", False)
            
            # Tag de niveau
            level = item.get("threat_level", "MEDIUM").lower()
            tags = (f"id_{qid}", "restored" if restored else level)
            
            status = " (restauré)" if restored else ""
            
            self.tree.insert(
                "", "end",
                values=(
                    self._format_date(item.get("quarantine_date", "")),
                    item.get("original_name", "?") + status,
                    item.get("threat_name", "Inconnu"),
                    item.get("threat_level", "?"),
                    self._format_size(item.get("original_size", 0))
                ),
                tags=tags
            )
        
        # Met à jour le sous-titre
        stats = self.manager.get_statistics()
        self.subtitle.configure(
            text=f"{stats['active']} fichier(s) actif(s) • "
                 f"{stats['restored']} restauré(s)"
        )
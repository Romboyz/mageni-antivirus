"""
Vue des menaces et alertes.

Affiche toutes les menaces détectées : temps réel + comportementales.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import os
import subprocess

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_core.management.database import Database
from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# TOOLTIP (bulle d'aide au survol)
# ============================================================================

class Tooltip:
    """
    Bulle d'aide qui s'affiche au survol.
    
    Utilisé pour afficher les infos complètes d'une ligne du tableau
    quand le texte est tronqué.
    """
    
    def __init__(self, widget, get_text_func):
        """
        Args:
            widget: Le widget à surveiller (ici, le Treeview)
            get_text_func: Fonction qui retourne le texte à afficher
        """
        self.widget = widget
        self.get_text_func = get_text_func
        self.tip_window = None
        self._after_id = None
        
        # Bind des événements
        widget.bind("<Motion>", self._on_motion)
        widget.bind("<Leave>", self._hide)
    
    def _on_motion(self, event):
        """Appelé quand la souris bouge sur le widget."""
        # Récupère la ligne sous la souris
        row_id = self.widget.identify_row(event.y)
        
        if not row_id:
            self._hide()
            return
        
        # Récupère le texte
        text = self.get_text_func(row_id)
        if not text:
            self._hide()
            return
        
        # Affiche le tooltip après un petit délai
        if self._after_id:
            self.widget.after_cancel(self._after_id)
        
        self._after_id = self.widget.after(
            500, lambda: self._show(event.x_root, event.y_root, text)
        )
    
    def _show(self, x, y, text):
        """Affiche le tooltip."""
        self._hide()
        
        # Crée la fenêtre
        self.tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)  # Pas de bordure
        tw.wm_geometry(f"+{x + 15}+{y + 15}")
        
        # Couleurs du tooltip
        tw.configure(bg=Colors.BORDER)
        
        # Label avec le texte
        label = tk.Label(
            tw, text=text,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            font=Fonts.BODY_S,
            justify="left",
            relief="flat", bd=0,
            padx=12, pady=8,
            wraplength=500
        )
        label.pack(padx=1, pady=1)
    
    def _hide(self, event=None):
        """Cache le tooltip."""
        if self._after_id:
            self.widget.after_cancel(self._after_id)
            self._after_id = None
        
        if self.tip_window:
            self.tip_window.destroy()
            self.tip_window = None


class ThreatsView(tk.Frame):
    """Vue des menaces et alertes."""
    
    def __init__(self, parent, on_status: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        
        # Force le chemin ABSOLU de la DB (comme dans app.py)
        try:
            from config import DATABASE_FILE
            self.db = Database(db_path=DATABASE_FILE)
            logger.info(f"📊 ThreatsView : DB = {self.db.db_path}")
        except Exception as e:
            logger.error(f"Erreur DB ThreatsView : {e}")
            self.db = Database()
        self._filter_source = tk.StringVar(value="all")
        self._filter_severity = tk.StringVar(value="all")
        self._auto_refresh_id = None
        
        self._build()
        self._schedule_auto_refresh()
    
    def _build(self):
        # En-tête
        header = tk.Frame(self, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        left = tk.Frame(header, bg=Colors.BG_PRIMARY)
        left.pack(side="left")
        
        tk.Label(
            left, text="🚨 Menaces & Alertes",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_L, anchor="w"
        ).pack(anchor="w")
        
        self.subtitle = tk.Label(
            left, text="",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT_MUTED,
            font=Fonts.BODY, anchor="w"
        )
        self.subtitle.pack(anchor="w", pady=(4, 0))
        
        # Boutons droite
        btns = tk.Frame(header, bg=Colors.BG_PRIMARY)
        btns.pack(side="right")
        
        tk.Button(
            btns, text="🔄 Rafraîchir",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self.refresh
        ).pack(side="left", padx=(0, 6))
        
        tk.Button(
            btns, text="✅ Tout marquer comme vu",
            bg=Colors.SUCCESS, fg=Colors.TEXT,
            activebackground="#3d9140", activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._acknowledge_all
        ).pack(side="left")
        
        # Filtres
        filters = tk.Frame(self, bg=Colors.BG_PRIMARY)
        filters.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))
        
        tk.Label(filters, text="Source :", bg=Colors.BG_PRIMARY,
                  fg=Colors.TEXT_SECONDARY, font=Fonts.BODY_S).pack(side="left")
        
        source_combo = ttk.Combobox(
            filters, textvariable=self._filter_source,
            values=["all", "realtime", "behavior"],
            state="readonly", width=12, font=Fonts.BODY_S
        )
        source_combo.pack(side="left", padx=(6, 20))
        source_combo.bind("<<ComboboxSelected>>", lambda e: self.refresh())
        
        tk.Label(filters, text="Sévérité :", bg=Colors.BG_PRIMARY,
                  fg=Colors.TEXT_SECONDARY, font=Fonts.BODY_S).pack(side="left")
        
        sev_combo = ttk.Combobox(
            filters, textvariable=self._filter_severity,
            values=["all", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
            state="readonly", width=12, font=Fonts.BODY_S
        )
        sev_combo.pack(side="left", padx=(6, 20))
        sev_combo.bind("<<ComboboxSelected>>", lambda e: self.refresh())
        
        # Tableau
        self._build_table()
    
    def _build_table(self):
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="both", expand=True, padx=Sizes.PADDING_XL,
                     pady=(0, Sizes.PADDING_L))
        
        frame = tk.Frame(section, bg=Colors.BG_SECONDARY,
                          highlightthickness=1, highlightbackground=Colors.BORDER)
        frame.pack(fill="both", expand=True)
        
        columns = ("time", "severity", "source", "type", "target", "desc", "status")
        self.tree = ttk.Treeview(frame, columns=columns, show="headings",
                                   style="Mageni.Treeview")
        
        self.tree.heading("time", text="Date")
        self.tree.heading("severity", text="Sévérité")
        self.tree.heading("source", text="Source")
        self.tree.heading("type", text="Type")
        self.tree.heading("target", text="Cible")
        self.tree.heading("desc", text="Description")
        self.tree.heading("status", text="Statut")
        
        self.tree.column("time", width=140, anchor="center")
        self.tree.column("severity", width=90, anchor="center")
        self.tree.column("source", width=90, anchor="center")
        self.tree.column("type", width=160, anchor="w")
        self.tree.column("target", width=250, anchor="w")
        self.tree.column("desc", width=250, anchor="w")
        self.tree.column("status", width=80, anchor="center")
        
        self.tree.pack(side="left", fill="both", expand=True, padx=2, pady=2)
        
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview,
                            style="Mageni.Vertical.TScrollbar")
        sb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        
        # Tags
        self.tree.tag_configure("critical", foreground=Colors.DANGER)
        self.tree.tag_configure("high", foreground=Colors.DANGER)
        self.tree.tag_configure("medium", foreground=Colors.WARNING)
        self.tree.tag_configure("low", foreground=Colors.INFO)
        self.tree.tag_configure("acknowledged", foreground=Colors.TEXT_MUTED)

        # === TOOLTIP au survol ===
        def get_tooltip_text(row_id):
            """Génère le texte du tooltip pour une ligne."""
            try:
                values = self.tree.item(row_id, "values")
                if len(values) < 7:
                    return None
                
                # Récupère les infos complètes depuis la DB (non tronquées)
                alert_id = self._get_alert_id(row_id)
                full_target = values[4]
                full_desc = values[5]
                
                # Essaie de récupérer les infos complètes depuis la DB
                if alert_id:
                    try:
                        # Récupère toutes les alertes (y'en a pas beaucoup)
                        alerts = self.db.get_alerts(limit=500)
                        for a in alerts:
                            if a.get("id") == alert_id:
                                full_target = a.get("target", "")
                                full_desc = a.get("description", "")
                                break
                    except Exception:
                        pass
                
                return (
                    f"📅 Date : {values[0]}\n"
                    f"⚠️  Sévérité : {values[1]}\n"
                    f"📡 Source : {values[2]}\n"
                    f"🔍 Type : {values[3]}\n"
                    f"📁 Cible :\n   {full_target}\n"
                    f"📝 Description :\n   {full_desc}"
                )
            except Exception:
                return None
        
        self._tooltip = Tooltip(self.tree, get_tooltip_text)

        # Double-clic pour ouvrir les détails
        self.tree.bind("<Double-1>", self._on_double_click)
        
        # Menu contextuel
        self.tree.bind("<Button-3>", self._show_context_menu)
        self._context_menu = tk.Menu(self, tearoff=0, bg=Colors.BG_SECONDARY,
                                       fg=Colors.TEXT, font=Fonts.BODY_S)
        self._context_menu.add_command(label="🔒 Mettre en quarantaine",
                                        command=self._quarantine_selected)
        self._context_menu.add_command(label="🔧 Réparer",
                                        command=self._repair_selected)
        self._context_menu.add_command(label="🗑️ Supprimer le fichier",
                                        command=self._delete_file_selected)
        self._context_menu.add_command(label="🔍 Voir le fichier",
                                        command=self._reveal_selected)
        self._context_menu.add_command(label="⛔ Ajouter aux exceptions",
                                        command=self._whitelist_selected)
        self._context_menu.add_separator()
        self._context_menu.add_command(label="✅ Marquer comme vu",
                                        command=self._acknowledge_selected)
        self._context_menu.add_command(label="🗑️ Supprimer l'alerte",
                                        command=self._delete_selected)
    
    # ========================================================================
    # ACTIONS
    # ========================================================================
    
    def _show_context_menu(self, event):
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
            try:
                self._context_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self._context_menu.grab_release()

    def _on_double_click(self, event):
        """Double-clic sur une alerte → affiche la fenêtre de détails."""
        row_id = self.tree.identify_row(event.y)
        if not row_id:
            return
        
        # Récupère les valeurs affichées
        values = self.tree.item(row_id, "values")
        if len(values) < 7:
            return
        
        alert_id = self._get_alert_id(row_id)
        
        # Récupère les infos complètes depuis la DB
        full_target = values[4]
        full_desc = values[5]
        full_data = None
        
        if alert_id:
            try:
                alerts = self.db.get_alerts(limit=500)
                for a in alerts:
                    if a.get("id") == alert_id:
                        full_data = a
                        full_target = a.get("target", "")
                        full_desc = a.get("description", "")
                        break
            except Exception:
                pass
        
        # Crée la fenêtre de détails
        self._show_details_window(
            alert_id, values, full_target, full_desc, full_data
        )
    
    def _show_details_window(self, alert_id, values, 
                              full_target, full_desc, full_data):
        """Ouvre une fenêtre avec tous les détails de l'alerte."""
        win = tk.Toplevel(self)
        win.title(f"Détails de l'alerte #{alert_id}")
        win.geometry("700x500")
        win.configure(bg=Colors.BG_PRIMARY)
        
        # Container avec padding
        container = tk.Frame(win, bg=Colors.BG_PRIMARY)
        container.pack(fill="both", expand=True, padx=20, pady=20)
        
        # === En-tête ===
        header = tk.Frame(container, bg=Colors.BG_PRIMARY)
        header.pack(fill="x", pady=(0, 20))
        
        severity = values[1]
        sev_color = {
            "CRITICAL": Colors.DANGER,
            "HIGH": Colors.DANGER,
            "MEDIUM": Colors.WARNING,
            "LOW": Colors.INFO,
        }.get(severity, Colors.TEXT)
        
        tk.Label(
            header, text=f"⚠️  {severity}",
            bg=Colors.BG_PRIMARY, fg=sev_color,
            font=Fonts.TITLE_M, anchor="w"
        ).pack(anchor="w")
        
        tk.Label(
            header, text=values[3],  # Type
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_S, anchor="w"
        ).pack(anchor="w", pady=(4, 0))
        
        # === Informations ===
        info_frame = tk.Frame(container, bg=Colors.BG_SECONDARY,
                               highlightthickness=1,
                               highlightbackground=Colors.BORDER)
        info_frame.pack(fill="x", pady=(0, 15))
        
        inner = tk.Frame(info_frame, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=15, pady=15)
        
        rows = [
            ("📅 Date", values[0]),
            ("📡 Source", values[2]),
            ("📊 Statut", values[6]),
        ]
        
        if full_data:
            rows.append(("🆔 ID", str(full_data.get("id", alert_id))))
            if full_data.get("pid"):
                rows.append(("🔢 PID", str(full_data.get("pid"))))
        
        for label, value in rows:
            row = tk.Frame(inner, bg=Colors.BG_SECONDARY)
            row.pack(fill="x", pady=3)
            
            tk.Label(
                row, text=f"{label} :",
                bg=Colors.BG_SECONDARY, fg=Colors.TEXT_MUTED,
                font=Fonts.BODY_S, width=15, anchor="w"
            ).pack(side="left")
            
            tk.Label(
                row, text=value,
                bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
                font=Fonts.BODY_S, anchor="w"
            ).pack(side="left", fill="x", expand=True)
        
        # === Cible ===
        tk.Label(
            container, text="📁 Cible :",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_S, anchor="w"
        ).pack(anchor="w", pady=(10, 5))
        
        target_frame = tk.Frame(container, bg=Colors.BG_TERTIARY)
        target_frame.pack(fill="x")
        
        target_text = tk.Text(
            target_frame, 
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            font=Fonts.MONO,
            relief="flat", bd=0,
            wrap="word", height=3,
            padx=10, pady=8
        )
        target_text.pack(fill="x")
        target_text.insert("1.0", full_target)
        target_text.configure(state="disabled")
        
        # === Description ===
        tk.Label(
            container, text="📝 Description :",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_S, anchor="w"
        ).pack(anchor="w", pady=(10, 5))
        
        desc_frame = tk.Frame(container, bg=Colors.BG_TERTIARY)
        desc_frame.pack(fill="both", expand=True)
        
        desc_text = tk.Text(
            desc_frame,
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            font=Fonts.BODY,
            relief="flat", bd=0,
            wrap="word",
            padx=10, pady=8
        )
        desc_text.pack(fill="both", expand=True)
        desc_text.insert("1.0", full_desc)
        desc_text.configure(state="disabled")
        
        # === Boutons ===
        btns = tk.Frame(container, bg=Colors.BG_PRIMARY)
        btns.pack(fill="x", pady=(15, 0))
        
        tk.Button(
            btns, text="📂 Ouvrir le dossier",
            bg=Colors.BG_TERTIARY, fg=Colors.TEXT,
            activebackground=Colors.BORDER_LIGHT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=lambda: self._open_folder(full_target)
        ).pack(side="left", padx=(0, 6))
        
        tk.Button(
            btns, text="❌ Fermer",
            bg=Colors.DANGER, fg=Colors.TEXT,
            activebackground=Colors.DANGER_HOVER,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=win.destroy
        ).pack(side="right")
        
        # Centrer la fenêtre
        win.update_idletasks()
        x = (win.winfo_screenwidth() - 700) // 2
        y = (win.winfo_screenheight() - 500) // 2
        win.geometry(f"700x500+{x}+{y}")
    
    def _open_folder(self, filepath):
        """Ouvre le dossier contenant le fichier."""
        if not filepath or not os.path.exists(filepath):
            messagebox.showinfo("Info", "Fichier introuvable.")
            return
        
        try:
            subprocess.Popen(f'explorer /select,"{filepath}"')
        except Exception as e:
            messagebox.showerror("Erreur", str(e))
    
    def _get_alert_id(self, item) -> int:
        """Extrait l'ID de l'alerte depuis les tags."""
        tags = self.tree.item(item, "tags")
        for tag in tags:
            if tag.startswith("id_"):
                try:
                    return int(tag[3:])
                except ValueError:
                    pass
        return 0
    
    def _acknowledge_selected(self):
        for item in self.tree.selection():
            aid = self._get_alert_id(item)
            if aid:
                self.db.acknowledge_alert(aid)
        self.refresh()
    
    def _acknowledge_all(self):
        if not messagebox.askyesno("Confirmer",
                                     "Marquer TOUTES les alertes comme vues ?"):
            return
        count = self.db.acknowledge_all_alerts()
        self.on_status(f"{count} alerte(s) marquée(s)", "success")
        self.refresh()
    
    def _reveal_selected(self):
        """Ouvre le dossier contenant le fichier."""
        sel = self.tree.selection()
        if not sel:
            return
        values = self.tree.item(sel[0], "values")
        target = values[4]
        
        if not target or not os.path.exists(target):
            messagebox.showinfo("Info", "Fichier introuvable.")
            return
        
        try:
            subprocess.Popen(f'explorer /select,"{target}"')
        except Exception as e:
            messagebox.showerror("Erreur", str(e))
    
    def _delete_selected(self):
        sel = self.tree.selection()
        if not sel:
            return
        if not messagebox.askyesno("Confirmer",
                                     f"Supprimer {len(sel)} alerte(s) ?"):
            return
        for item in sel:
            aid = self._get_alert_id(item)
            if aid:
                self.db.delete_alert(aid)
        self.refresh()
    
    # ========================================================================
    # RAFRAÎCHISSEMENT
    # ========================================================================
    
    def _format_date(self, iso: str) -> str:
        try:
            from datetime import datetime
            dt = datetime.fromisoformat(iso)
            return dt.strftime("%d/%m %H:%M:%S")
        except Exception:
            return iso[:16] if iso else ""
    
    def _schedule_auto_refresh(self):
        self.refresh()
        self._auto_refresh_id = self.after(5000, self._schedule_auto_refresh)
    
    def destroy(self):
        if self._auto_refresh_id:
            try:
                self.after_cancel(self._auto_refresh_id)
            except Exception:
                pass
        super().destroy()

    def _get_selected_target(self) -> str:
        """Retourne le chemin cible de la ligne sélectionnée."""
        sel = self.tree.selection()
        if not sel:
            return ""
        values = self.tree.item(sel[0], "values")
        return values[4] if len(values) > 4 else ""

    def _quarantine_selected(self):
        """Met le fichier sélectionné en quarantaine."""
        target = self._get_selected_target()
        if not target or not os.path.exists(target):
            messagebox.showinfo("Info", "Fichier introuvable ou déjà supprimé.")
            return

        # Vérifie si déjà en quarantaine
        if self._is_in_quarantine(target):
            messagebox.showinfo(
                "Déjà en quarantaine",
                f"Ce fichier est déjà en quarantaine :\n\n{target}\n\n"
                f"Utilisez le menu Quarantaine pour le gérer."
            )
            return
        
        # Vérifie l'existence
        if not os.path.exists(target):
            messagebox.showinfo(
                "Fichier introuvable",
                f"Le fichier n'existe plus à cet emplacement :\n\n{target}\n\n"
                f"Il a probablement été supprimé ou déplacé."
            )
            return
        
        if not messagebox.askyesno(
            "Mise en quarantaine",
            f"Fichier :\n{target}\n\nDéplacer en quarantaine ?"
        ):
            return
        
        try:
            from mageni_core.protection.quarantine import QuarantineManager
            from mageni_core.engine.signature_detector import ThreatInfo
            
            qm = QuarantineManager()
            
            # Récupère les infos de l'alerte
            sel = self.tree.selection()[0]
            values = self.tree.item(sel, "values")
            severity = values[1]
            
            threat = ThreatInfo(
                hash_value="alert_detected",
                malware_name=values[3] or "Unknown.Threat",
                threat_level=severity,
                description=f"Mis en quarantaine depuis alertes ({severity})",
                filepath=target
            )
            
            qid = qm.quarantine_file(target, threat)
            if qid:
                # Enregistre une alerte
                try:
                    self.db.add_alert(
                        alert_type="QUARANTINED",
                        severity=severity,
                        source="behavior",
                        target=target,
                        pid=0,
                        description=f"Mis en quarantaine (ID {qid[:8]})"
                    )
                except Exception:
                    pass
                
                self.on_status(f"Quarantaine : {qid[:8]}...", "success")
                messagebox.showinfo("Succès",
                                     f"Fichier en quarantaine.\nID : {qid[:8]}...")
                self.refresh()
            else:
                messagebox.showerror("Erreur",
                                      "Impossible de mettre en quarantaine.")
        except Exception as e:
            logger.exception("Erreur quarantaine depuis alertes")
            messagebox.showerror("Erreur", str(e))

    def _repair_selected(self):
        """Tente de réparer le fichier sélectionné."""
        target = self._get_selected_target()
        if not target:
            return
        
        # Vérifie si le fichier est en quarantaine
        if self._is_in_quarantine(target):
            messagebox.showinfo(
                "Fichier en quarantaine",
                f"Ce fichier est actuellement en quarantaine.\n\n"
                f"Il est isolé et ne peut pas être exécuté.\n\n"
                f"Pour le traiter :\n"
                f"  • Menu Quarantaine → Restaurer (si faux positif)\n"
                f"  • Menu Quarantaine → Supprimer définitivement"
            )
            return
        
        # Vérifie l'existence
        if not os.path.exists(target):
            messagebox.showinfo(
                "Fichier introuvable",
                f"Le fichier n'existe plus à cet emplacement :\n\n{target}\n\n"
                f"Il a probablement été :\n"
                f"  • Supprimé définitivement\n"
                f"  • Déplacé ou renommé\n"
                f"  • Mis en quarantaine puis supprimé"
            )
            return
        
        # Récupère la sévérité
        sel = self.tree.selection()[0]
        values = self.tree.item(sel, "values")
        severity = values[1] if len(values) > 1 else "MEDIUM"
        
        try:
            from mageni_core.protection.auto_actions import AutoActions
            actions = AutoActions()
            ok, msg = actions.try_repair(target, severity)
            
            if ok:
                messagebox.showinfo("Réparation réussie", msg)
                self.on_status("Fichier réparé", "success")
            else:
                if messagebox.askyesno(
                    "Réparation non disponible",
                    f"{msg}\n\n"
                    "Voulez-vous mettre ce fichier en quarantaine ?"
                ):
                    self._quarantine_selected()
        except Exception as e:
            logger.exception("Erreur réparation")
            messagebox.showerror("Erreur", str(e))

    def _is_in_quarantine(self, filepath: str) -> bool:
        """
        Vérifie si un fichier est actuellement en quarantaine.
        
        Args:
            filepath: Chemin d'origine du fichier
        
        Returns:
            True si le fichier est en quarantaine
        """
        try:
            from mageni_core.protection.quarantine import QuarantineManager
            qm = QuarantineManager()
            
            # Normalise le chemin pour comparaison
            target_norm = os.path.normpath(filepath).lower()
            
            for item in qm.list_quarantined():
                original = item.get("original_path", "")
                if os.path.normpath(original).lower() == target_norm:
                    if not item.get("restored", False):
                        return True
        except Exception as e:
            logger.debug(f"Erreur check quarantaine : {e}")
        
        return False

    def _delete_file_selected(self):
        """Supprime le fichier avec SecureRemover."""
        target = self._get_selected_target()
        if not target:
            return

        # Vérifie si en quarantaine
        if self._is_in_quarantine(target):
            messagebox.showinfo(
                "Fichier en quarantaine",
                f"Ce fichier est en quarantaine.\n\n"
                f"Pour le supprimer :\n"
                f"  Menu Quarantaine → sélectionner → Supprimer définitivement"
            )
            return

        if not os.path.exists(target):
            messagebox.showinfo(
                "Fichier introuvable",
                f"Le fichier n'existe plus :\n\n{target}\n\n"
                f"Il a probablement été supprimé ou déplacé."
            )
            return
        
        if not messagebox.askyesno(
            "⚠️ Suppression définitive",
            f"Fichier :\n{target}\n\n"
            f"Cette action est IRRÉVERSIBLE.\n"
            f"Le fichier sera écrasé avant suppression.\n\n"
            f"Continuer ?"
        ):
            return
        
        try:
            from mageni_core.protection.remover import SecureRemover
            remover = SecureRemover()
            ok, msg = remover.remove(target, "SECURE")
            
            if ok:
                self.db.add_alert(
                    alert_type="FILE_DELETED",
                    severity="HIGH",
                    source="behavior",
                    target=target,
                    pid=0,
                    description=f"Fichier supprimé de façon sécurisée"
                )
                self.on_status(f"Fichier supprimé", "success")
                messagebox.showinfo("Succès", f"Fichier supprimé.\n{msg}")
                self.refresh()
            else:
                messagebox.showerror("Erreur", f"Échec : {msg}")
        except Exception as e:
            logger.exception("Erreur suppression depuis alertes")
            messagebox.showerror("Erreur", str(e))

    def _whitelist_selected(self):
        """Ajoute le fichier aux exceptions."""
        target = self._get_selected_target()
        if not target:
            return
        
        if not messagebox.askyesno(
            "Ajouter aux exceptions",
            f"Ajouter ce fichier aux exceptions ?\n\n{target}\n\n"
            "Les futures détections sur ce fichier seront ignorées."
        ):
            return
        
        try:
            import json
            from config import DATA_DIR
            whitelist_file = os.path.join(DATA_DIR, "whitelist.json")
            
            # Charge ou crée
            if os.path.exists(whitelist_file):
                with open(whitelist_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
            else:
                data = {"paths": [], "hashes": []}
            
            # Ajoute le chemin
            if target not in data["paths"]:
                data["paths"].append(target)
            
            with open(whitelist_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            
            self.db.add_alert(
                alert_type="WHITELISTED",
                severity="LOW",
                source="behavior",
                target=target,
                pid=0,
                description="Ajouté aux exceptions par l'utilisateur"
            )
            
            self.on_status(f"Ajouté aux exceptions", "success")
            messagebox.showinfo("Succès",
                                 f"Fichier ajouté aux exceptions.\n\n{target}")
            self.refresh()
        except Exception as e:
            logger.exception("Erreur whitelist")
            messagebox.showerror("Erreur", str(e))
    
    def refresh(self):
        """Recharge la liste des alertes."""
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        try:
            source = None if self._filter_source.get() == "all" \
                else self._filter_source.get()
            severity = None if self._filter_severity.get() == "all" \
                else self._filter_severity.get()
            
            alerts = self.db.get_alerts(limit=500, source=source, severity=severity)
            
            for a in alerts:
                sev = (a.get("severity") or "MEDIUM").lower()
                
                if a.get("acknowledged"):
                    tags = ("acknowledged",)
                else:
                    tags = (sev,)
                
                # Ajoute l'ID dans les tags
                tags = tags + (f"id_{a.get('id', 0)}",)
                
                target = a.get("target", "") or ""
                if len(target) > 45:
                    target = "..." + target[-42:]
                
                desc = a.get("description", "") or ""
                if len(desc) > 60:
                    desc = desc[:57] + "..."
                
                self.tree.insert(
                    "", "end",
                    values=(
                        self._format_date(a.get("detected_at", "")),
                        a.get("severity", "?"),
                        a.get("source", "?"),
                        a.get("alert_type", "?"),
                        target,
                        desc,
                        "✓ Vu" if a.get("acknowledged") else "● Nouveau"
                    ),
                    tags=tags
                )
            
            total = len(alerts)
            unack = sum(1 for a in alerts if not a.get("acknowledged"))
            self.subtitle.configure(text=f"{total} alerte(s) • {unack} non vue(s)")
        
        except Exception as e:
            logger.error(f"Erreur refresh menaces : {e}")
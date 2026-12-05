"""
Vue d'analyse (scan).
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import os

from mageni_gui.theme import Colors, Fonts, Sizes
from mageni_core.engine.scanner import Scanner
from mageni_core.engine.threat_analyzer import Verdict
from mageni_core.protection.quarantine import QuarantineManager
from mageni_core.utils.logger import get_logger

logger = get_logger()


class ScanCancelled(Exception):
    """Exception levée quand l'utilisateur arrête le scan."""
    pass


class ScanView(tk.Frame):
    """Vue pour lancer les analyses."""
    
    def __init__(self, parent, on_status: callable = None, 
                on_scan_finished: callable = None):
        super().__init__(parent, bg=Colors.BG_PRIMARY)
        self.on_status = on_status or (lambda *a, **kw: None)
        self.on_scan_finished = on_scan_finished or (lambda: None)
        
        self.scanner = None
        self.is_scanning = False
        self._stop_requested = False
        
        self._build()
    
    def _build(self):
        self._build_scan_options()
        self._build_progress_area()
        self._build_results_area()
    
    # ========================================================================
    # CONSTRUCTION UI
    # ========================================================================
    
    def _build_scan_options(self):
        section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        section.pack(fill="x", padx=Sizes.PADDING_XL, pady=(Sizes.PADDING_L, Sizes.PADDING))
        
        tk.Label(
            section, text="🔍 Choisissez votre analyse",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M, anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        cards_frame = tk.Frame(section, bg=Colors.BG_PRIMARY)
        cards_frame.pack(fill="x")
        
        for i in range(3):
            cards_frame.grid_columnconfigure(i, weight=1, uniform="scan_card")
        
        self._create_scan_card(
            cards_frame, 0,
            "⚡ Analyse rapide",
            "Dossiers critiques uniquement\n(Téléchargements, Bureau, Temp...)",
            "~1-5 minutes", Colors.ACCENT, self._start_quick_scan
        )
        self._create_scan_card(
            cards_frame, 1,
            "🔍 Analyse complète",
            "Tous les disques et fichiers\n(Peut durer plusieurs heures)",
            "~1-3 heures", Colors.WARNING, self._start_full_scan
        )
        self._create_scan_card(
            cards_frame, 2,
            "📁 Analyse personnalisée",
            "Fichier ou dossier spécifique\n(Choix manuel)",
            "Variable", Colors.BG_TERTIARY, self._start_custom_scan
        )
    
    def _create_scan_card(self, parent, col, title, description,
                            duration, color, command):
        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1, highlightbackground=Colors.BORDER)
        card.grid(row=0, column=col, padx=6, sticky="nsew")
        
        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="both", expand=True, padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)
        
        tk.Label(inner, text=title, bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
                  font=Fonts.TITLE_S, anchor="w").pack(anchor="w")
        
        tk.Label(inner, text=description, bg=Colors.BG_SECONDARY,
                  fg=Colors.TEXT_SECONDARY, font=Fonts.BODY_S,
                  justify="left", anchor="w").pack(anchor="w",
                                                    pady=(Sizes.PADDING_S, Sizes.PADDING))
        
        tk.Label(inner, text=f"⏱️ {duration}", bg=Colors.BG_SECONDARY,
                  fg=Colors.TEXT_MUTED, font=Fonts.SMALL,
                  anchor="w").pack(anchor="w", pady=(0, Sizes.PADDING))
        
        tk.Button(
            inner, text="Démarrer", bg=color, fg=Colors.TEXT,
            activebackground=Colors.ACCENT_HOVER if color == Colors.ACCENT else Colors.BORDER_LIGHT,
            activeforeground=Colors.TEXT, font=Fonts.BUTTON,
            relief="flat", bd=0, padx=Sizes.PADDING, pady=8,
            cursor="hand2", command=command
        ).pack(fill="x")
    
    def _build_progress_area(self):
        """Zone de progression (créée mais pas affichée au départ)."""
        self.progress_section = tk.Frame(self, bg=Colors.BG_PRIMARY)
        
        # === Ligne 1 : label de progression + pourcentage ===
        info_row = tk.Frame(self.progress_section, bg=Colors.BG_PRIMARY)
        info_row.pack(fill="x", pady=(0, 8))
        
        self.progress_label = tk.Label(
            info_row,
            text="",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.BODY,
            anchor="w"
        )
        self.progress_label.pack(side="left", fill="x", expand=True)
        
        self.percent_label = tk.Label(
            info_row, text="0%",
            bg=Colors.BG_PRIMARY, fg=Colors.ACCENT,
            font=("Segoe UI", 11, "bold")
        )
        self.percent_label.pack(side="right")
        
        # === Ligne 2 : barre de progression + bouton stop ===
        progress_row = tk.Frame(self.progress_section, bg=Colors.BG_PRIMARY)
        progress_row.pack(fill="x")
        
        self.progress_bar = ttk.Progressbar(
            progress_row,
            mode="determinate",
            style="Mageni.Horizontal.TProgressbar",
            maximum=100
        )
        # La barre est pack-ée dans _show_progress
        
        self.stop_btn = tk.Button(
            progress_row, text="⏹️  Arrêter",
            bg=Colors.DANGER, fg=Colors.TEXT,
            activebackground=Colors.DANGER_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=6, cursor="hand2",
            command=self._stop_scan
        )
        # Le bouton est pack-é dans _show_progress
    
    def _build_results_area(self):
        """Zone de résultats."""
        self.results_container = tk.Frame(self, bg=Colors.BG_PRIMARY)
        self.results_container.pack(
            fill="both", expand=True,
            padx=Sizes.PADDING_XL, pady=(Sizes.PADDING, Sizes.PADDING_XL)
        )
        
        tk.Label(
            self.results_container, text="📋 Résultats",
            bg=Colors.BG_PRIMARY, fg=Colors.TEXT,
            font=Fonts.TITLE_M, anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))
        
        table_frame = tk.Frame(self.results_container, bg=Colors.BG_SECONDARY,
                                highlightthickness=1, highlightbackground=Colors.BORDER)
        table_frame.pack(fill="both", expand=True)

        # Boutons d'action sous le tableau
        actions = tk.Frame(self.results_container, bg=Colors.BG_PRIMARY)
        actions.pack(fill="x", pady=(Sizes.PADDING, 0))
        
        tk.Button(
            actions, text="🔒  Quarantaine",
            bg=Colors.WARNING, fg=Colors.TEXT,
            activebackground="#d68910", activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._quarantine_selected
        ).pack(side="left", padx=(0, Sizes.PADDING_S))
        
        tk.Button(
            actions, text="🗑️  Supprimer (sécurisé)",
            bg=Colors.DANGER, fg=Colors.TEXT,
            activebackground=Colors.DANGER_HOVER, activeforeground=Colors.TEXT,
            font=Fonts.BUTTON, relief="flat", bd=0,
            padx=Sizes.PADDING, pady=8, cursor="hand2",
            command=self._delete_selected_secure
        ).pack(side="left")
        
        columns = ("file", "verdict", "score", "threat")
        self.results_tree = ttk.Treeview(
            table_frame, columns=columns, show="headings",
            style="Mageni.Treeview", height=8
        )
        
        self.results_tree.heading("file", text="Fichier")
        self.results_tree.heading("verdict", text="Verdict")
        self.results_tree.heading("score", text="Score")
        self.results_tree.heading("threat", text="Menace")
        
        self.results_tree.column("file", width=400, anchor="w")
        self.results_tree.column("verdict", width=120, anchor="center")
        self.results_tree.column("score", width=80, anchor="center")
        self.results_tree.column("threat", width=250, anchor="w")
        
        self.results_tree.pack(fill="both", expand=True, padx=2, pady=2)
        
        scrollbar = ttk.Scrollbar(
            table_frame, orient="vertical",
            command=self.results_tree.yview,
            style="Mageni.Vertical.TScrollbar"
        )
        scrollbar.pack(side="right", fill="y")
        self.results_tree.configure(yscrollcommand=scrollbar.set)
        
        self.results_tree.tag_configure("infected", foreground=Colors.DANGER)
        self.results_tree.tag_configure("suspicious", foreground=Colors.WARNING)
        self.results_tree.tag_configure("clean", foreground=Colors.SUCCESS)
        
        self.results_tree.bind("<Double-1>", self._on_result_double_click)
    
    # ========================================================================
    # PROGRESSION
    # ========================================================================
    
    def _show_progress(self, message: str):
        """Affiche la zone de progression."""
        if not self.progress_section.winfo_ismapped():
            self.progress_section.pack(
                fill="x", padx=Sizes.PADDING_XL,
                pady=(Sizes.PADDING_L, Sizes.PADDING),
                before=self.results_container
            )
        
        self.progress_label.configure(text=message)
        self.percent_label.configure(text="...")
        
        if not self.progress_bar.winfo_ismapped():
            self.progress_bar.pack(side="left", fill="x", expand=True, padx=(0, 8))
        
        if not self.stop_btn.winfo_ismapped():
            self.stop_btn.pack(side="right")
        
        self.stop_btn.configure(state="normal", text="⏹️  Arrêter")
        
        # ⚡ Démarre en mode INDÉTERMINÉ (barre qui tourne)
        self.progress_bar.stop()
        self.progress_bar.configure(mode="indeterminate", value=0)
        self.progress_bar.start(10)
        
        self.update_idletasks()
    
    def _hide_progress(self):
        """Cache la zone de progression."""
        self.progress_bar.stop()
        self.progress_bar.configure(value=0)
        self.progress_bar.pack_forget()
        self.stop_btn.pack_forget()
        self.progress_section.pack_forget()
    
    # ========================================================================
    # SCANNER
    # ========================================================================
    
    def _ensure_scanner(self) -> bool:
        if self.scanner is not None:
            return True
        try:
            self.scanner = Scanner()
            if not self.scanner.initialize():
                messagebox.showerror(
                    "Erreur",
                    "Impossible d'initialiser le scanner.\n"
                    "Vérifiez que les signatures et règles sont présentes."
                )
                self.scanner = None
                return False
            return True
        except Exception as e:
            messagebox.showerror("Erreur", f"Erreur d'initialisation : {e}")
            return False
    
    def _clear_results(self):
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
    
    # ========================================================================
    # DÉMARRAGE DES SCANS
    # ========================================================================
    
    def _check_stale_scan(self):
        """Débloque un scan fantôme si besoin."""
        if not self.is_scanning:
            return
        try:
            label_text = self.progress_label.cget("text")
            if not label_text:
                self.is_scanning = False
                self._stop_requested = False
                self._hide_progress()
        except Exception:
            self.is_scanning = False
            self._stop_requested = False
    
    def _start_quick_scan(self):
        self._check_stale_scan()
        if self.is_scanning:
            messagebox.showwarning("Attention", "Un scan est déjà en cours")
            return
        self._run_scan_async("quick", None)
    
    def _start_full_scan(self):
        self._check_stale_scan()
        if self.is_scanning:
            messagebox.showwarning("Attention", "Un scan est déjà en cours")
            return
        if not messagebox.askyesno(
            "Confirmation",
            "L'analyse complète peut prendre plusieurs heures.\nContinuer ?"
        ):
            return
        self._run_scan_async("full", None)
    
    def _start_custom_scan(self):
        self._check_stale_scan()
        if self.is_scanning:
            messagebox.showwarning("Attention", "Un scan est déjà en cours")
            return
        
        choice = messagebox.askyesnocancel(
            "Type de cible",
            "Analyser un DOSSIER ?\n\nOui = Dossier\nNon = Fichier\nAnnuler = Abandonner"
        )
        if choice is None:
            return
        
        if choice:
            path = filedialog.askdirectory(title="Choisir un dossier à analyser")
        else:
            path = filedialog.askopenfilename(title="Choisir un fichier à analyser")
        
        if not path:
            return
        
        self._run_scan_async("custom", path)
    
    # ========================================================================
    # THREAD DE SCAN
    # ========================================================================
    
    def _run_scan_async(self, scan_type: str, target):
        """Lance un scan dans un thread séparé."""
        if not self._ensure_scanner():
            return
        
        self.is_scanning = True
        self._stop_requested = False
        self._clear_results()
        
        # Message initial
        if scan_type == "quick":
            msg = "Analyse rapide en cours..."
        elif scan_type == "full":
            msg = "Analyse complète en cours..."
        else:
            msg = f"Analyse de {os.path.basename(str(target))}..."
        
        # Affiche la progression AVANT de démarrer le thread
        self._show_progress(msg)
        self.on_status(msg, "info")
        
        # File d'attente thread-safe
        from queue import Queue, Empty
        ui_queue = Queue()
        
        def progress_callback(count, filepath, result, total_files=0):
            if self._stop_requested:
                raise ScanCancelled()
            ui_queue.put(("progress", count, filepath, result, total_files))
        
        def worker():
            try:
                if scan_type == "quick":
                    results = self.scanner.quick_scan(progress_callback=progress_callback)
                elif scan_type == "full":
                    results = self.scanner.full_scan(progress_callback=progress_callback)
                elif scan_type == "custom":
                    results = self.scanner.custom_scan(target, progress_callback=progress_callback)
                else:
                    results = []
                ui_queue.put(("done", len(results)))
            except ScanCancelled:
                ui_queue.put(("cancelled",))
            except Exception as e:
                logger.exception("Erreur scan")
                ui_queue.put(("error", str(e)))
        
        def poll_queue():
            try:
                while True:
                    try:
                        msg = ui_queue.get_nowait()
                    except Empty:
                        break
                    
                    if msg[0] == "progress":
                        _, count, filepath, result, total_files = msg
                        self._on_progress(count, filepath, result, total_files)
                    elif msg[0] == "done":
                        self._on_scan_finished()
                        return
                    elif msg[0] == "cancelled":
                        self.on_status("Analyse arrêtée", "warning")
                        self._on_scan_finished(cancelled=True)
                        return
                    elif msg[0] == "error":
                        messagebox.showerror("Erreur", msg[1])
                        self._on_scan_finished()
                        return
            except Exception as e:
                logger.error(f"Erreur poll queue : {e}")
            
            self.after(100, poll_queue)
        
        threading.Thread(target=worker, daemon=True).start()
        self.after(100, poll_queue)
    
    # ========================================================================
    # CALLBACKS
    # ========================================================================
    
    def _on_progress(self, count: int, filepath: str, result, total_files: int = 0):
        """Appelé pour chaque fichier analysé."""
        name = os.path.basename(filepath) if filepath else "?"
        
        if total_files > 0:
            # Mode DÉTERMINÉ avec %
            if self.progress_bar.cget("mode") != "determinate":
                self.progress_bar.stop()
                self.progress_bar.configure(mode="determinate", maximum=100, value=0)
            
            percent = min(100, int((count / total_files) * 100))
            self.progress_bar.configure(value=percent)
            self.percent_label.configure(text=f"{percent}%")
            self.progress_label.configure(
                text=f"🔍 [{count}/{total_files}] {name}"
            )
        else:
            # Mode INDÉTERMINÉ (comptage en cours)
            if self.progress_bar.cget("mode") != "indeterminate":
                self.progress_bar.configure(mode="indeterminate")
                self.progress_bar.start(10)
            
            self.percent_label.configure(text="...")
            self.progress_label.configure(text=f"🔍 [{count}] {name}")
        
        self.progress_bar.update_idletasks()
        
        if result.verdict != Verdict.CLEAN:
            self._add_result_row(result)
    def _add_result_row(self, result):
        """Ajoute une ligne au tableau."""
        threat_name = result.threats[0].malware_name if result.threats else ""
        tag = "infected" if result.verdict == Verdict.INFECTED else "suspicious"
        
        self.results_tree.insert(
            "", "end",
            values=(result.filepath, result.verdict.value,
                    result.score, threat_name),
            tags=(tag,)
        )
        
        children = self.results_tree.get_children()
        if children:
            self.results_tree.see(children[-1])
    
    def _on_scan_finished(self, cancelled: bool = False):
        self.is_scanning = False
        self._stop_requested = False
        self._hide_progress()
        
        count = len(self.results_tree.get_children())

        # Rafraîchit les autres vues (via le callback parent si dispo)
        if hasattr(self, 'on_status') and self.on_status:
            # On utilise le statusbar, qui est relié à l'app
            pass
        
        if cancelled:
            self.on_status(f"Analyse arrêtée ({count} menace(s))", "warning")
            return
        
        if count == 0:
            self.on_status("Analyse terminée : aucune menace détectée", "success")
            messagebox.showinfo("Analyse terminée", "Aucune menace détectée. ✅")
        else:
            self.on_status(f"Analyse terminée : {count} menace(s)", "warning")
            messagebox.showwarning(
                "Analyse terminée",
                f"{count} menace(s) détectée(s).\nVérifiez le tableau."
            )

        # Rafraîchit les autres vues
        try:
            self.on_scan_finished()
        except Exception as e:
            logger.error(f"Erreur callback scan finished : {e}")
    
    def _stop_scan(self):
        if not self.is_scanning:
            return
        self._stop_requested = True
        self.on_status("Arrêt demandé...", "warning")
        self.stop_btn.configure(state="disabled", text="⏹️  Arrêt...")
    
    def _on_result_double_click(self, event):
        """Double-clic sur un résultat → quarantaine."""
        sel = self.results_tree.selection()
        if not sel:
            return
        
        values = self.results_tree.item(sel[0], "values")
        filepath = values[0]
        verdict = values[1]
        
        if verdict == "CLEAN":
            return
        
        if not messagebox.askyesno(
            "Mettre en quarantaine ?",
            f"Fichier : {filepath}\nVerdict : {verdict}\n\nDéplacer en quarantaine ?"
        ):
            return
        
        try:
            from mageni_core.engine.signature_detector import ThreatInfo
            
            qm = QuarantineManager()
            threat = ThreatInfo(
                hash_value="gui_detected",
                malware_name=values[3] or "Unknown.Threat",
                threat_level="HIGH" if verdict == "INFECTED" else "MEDIUM",
                description=f"Détecté par l'interface ({verdict})",
                filepath=filepath
            )
            
            qid = qm.quarantine_file(filepath, threat)
            if qid:
                logger.info(f"✅ Quarantaine GUI réussie : {qid}")

                # Enregistre aussi une alerte
                try:
                    from mageni_core.management.database import Database
                    db = Database()
                    db.add_alert(
                        alert_type="QUARANTINED",
                        severity="HIGH" if verdict == "INFECTED" else "MEDIUM",
                        source="behavior",
                        target=filepath,
                        pid=0,
                        description=f"Mis en quarantaine ({verdict})"
                    )
                except Exception as e:
                    logger.error(f"Erreur enregistrement alerte quarantaine : {e}")

                self.on_status(f"Quarantaine : {qid[:8]}...", "success")
                messagebox.showinfo(
                    "Quarantaine",
                    f"Fichier déplacé en quarantaine.\nID : {qid[:8]}..."
                )
                self.results_tree.delete(sel[0])
                
                # Rafraîchit toutes les vues (Quarantaine + Accueil)
                try:
                    self.on_scan_finished()
                except Exception as e:
                    logger.error(f"Erreur refresh vues : {e}")
            else:
                messagebox.showerror("Erreur", "Impossible de mettre en quarantaine.")
        except Exception as e:
            logger.exception("Erreur quarantaine")
            messagebox.showerror("Erreur", str(e))

    def _get_selected_filepath(self):
        """Retourne le filepath de la ligne sélectionnée."""
        sel = self.results_tree.selection()
        if not sel:
            return None, None, None
        values = self.results_tree.item(sel[0], "values")
        return sel[0], values[0], values[1]  # (item_id, filepath, verdict)
    
    def _quarantine_selected(self):
        """Met en quarantaine la ligne sélectionnée."""
        item_id, filepath, verdict = self._get_selected_filepath()
        if not filepath:
            messagebox.showinfo("Info", "Sélectionnez une ligne dans le tableau.")
            return
        
        if not messagebox.askyesno(
            "Mise en quarantaine",
            f"Fichier : {filepath}\n\nDéplacer en quarantaine ?"
        ):
            return
        
        try:
            from mageni_core.engine.signature_detector import ThreatInfo
            
            qm = QuarantineManager()
            threat = ThreatInfo(
                hash_value="gui_detected",
                malware_name="Unknown.Threat",
                threat_level="HIGH" if verdict == "INFECTED" else "MEDIUM",
                description=f"Détecté par l'interface ({verdict})",
                filepath=filepath
            )
            
            qid = qm.quarantine_file(filepath, threat)
            if qid:
                self.on_status(f"Quarantaine : {qid[:8]}...", "success")
                self.results_tree.delete(item_id)
            else:
                messagebox.showerror("Erreur", "Impossible de mettre en quarantaine.")
        except Exception as e:
            logger.exception("Erreur quarantaine")
            messagebox.showerror("Erreur", str(e))
    
    def _delete_selected_secure(self):
        """Supprime de manière sécurisée la ligne sélectionnée."""
        item_id, filepath, verdict = self._get_selected_filepath()
        if not filepath:
            messagebox.showinfo("Info", "Sélectionnez une ligne dans le tableau.")
            return
        
        # Demande la méthode
        from tkinter import simpledialog
        method = messagebox.askquestion(
            "Méthode de suppression",
            "Choisir la méthode :\n\n"
            "Oui  = SECURE (3 passes, recommandé)\n"
            "Non  = FAST (rapide, 1 passe)"
        )
        method_str = "SECURE" if method == "yes" else "FAST"
        
        if not messagebox.askyesno(
            "⚠️ Confirmation",
            f"Fichier : {filepath}\n"
            f"Méthode : {method_str}\n\n"
            "Suppression DÉFINITIVE et IRRÉVERSIBLE.\n"
            "Continuer ?"
        ):
            return
        
        try:
            from mageni_core.protection.remover import SecureRemover
            
            remover = SecureRemover()
            ok, msg = remover.remove(filepath, method_str)
            
            if ok:
                self.on_status(f"Supprimé ({method_str})", "success")
                self.results_tree.delete(item_id)
                messagebox.showinfo("Succès", f"Fichier supprimé.\n{msg}")
            else:
                messagebox.showerror("Erreur", f"Échec : {msg}")
        except Exception as e:
            logger.exception("Erreur suppression sécurisée")
            messagebox.showerror("Erreur", str(e))
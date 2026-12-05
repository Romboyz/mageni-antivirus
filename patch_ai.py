"""
Patch de sécurité : désactivation de l'IA par défaut.

Ce script modifie 3 fichiers pour ajouter un garde-fou 'ai_enabled'
en base de données (désactivé par défaut) et vérifier ce flag dans
le scanner avant tout appel à l'IA.

Auteur : Mageni Team
Date : 2026-01-01
"""

import os
import re
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def patch_database():
    """Ajoute 'ai_enabled' dans les settings par défaut de Database."""
    path = os.path.join(BASE_DIR, "mageni_core", "management", "database.py")
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    # Vérifie si le patch est déjà appliqué
    if '"ai_enabled"' in content:
        print("✅ database.py : déjà patché")
        return True

    # Cherche le bloc de defaults et ajoute ai_enabled
    old = '''            defaults = {
                "auto_quarantine_mode": "balanced",   # strict / balanced / manual
                "terminate_before_quarantine": "1",   # 1 = oui, 0 = non
                "block_by_rename": "0",               # 1 = oui, 0 = non
                "verses_enabled": "1",
                "username": "",
            }'''
    new = '''            defaults = {
                "auto_quarantine_mode": "balanced",   # strict / balanced / manual
                "terminate_before_quarantine": "1",   # 1 = oui, 0 = non
                "block_by_rename": "0",               # 1 = oui, 0 = non
                "verses_enabled": "1",
                "username": "",
                # ⚠️ SÉCURITÉ : l'IA est désactivée par défaut.
                # Le modèle actuel est entraîné sur des données synthétiques
                # et génère des faux positifs massifs (PDF, images...).
                # À réactiver UNIQUEMENT après migration vers EMBER/XGBoost.
                "ai_enabled": "0",
            }'''

    if old not in content:
        print("❌ database.py : bloc 'defaults' introuvable. Patch annulé.")
        return False

    content = content.replace(old, new)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ database.py : ai_enabled='0' ajouté aux defaults")
    return True


def patch_scanner():
    """Ajoute la vérification _ai_enabled dans Scanner.scan_file()."""
    path = os.path.join(BASE_DIR, "mageni_core", "engine", "scanner.py")
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    if "_ai_enabled" in content:
        print("✅ scanner.py : déjà patché")
        return True

    # 1) Ajout de l'attribut dans __init__
    old_init = '''        # État
        self._is_ready = False

        # ID du scan en cours
        self._current_scan_id = None'''
    new_init = '''        # État
        self._is_ready = False

        # ID du scan en cours
        self._current_scan_id = None

        # ⚠️ SÉCURITÉ : flag IA (désactivé par défaut, lu depuis la DB)
        self._ai_enabled = False'''

    if old_init not in content:
        print("❌ scanner.py : bloc __init__ introuvable. Patch annulé.")
        return False
    content = content.replace(old_init, new_init)

    # 2) Lecture du flag dans initialize()
    old_init2 = '''        # Charge l'IA (optionnel)
        ai_ok = False
        if self.ai_detector.is_available():
            ai_ok = self.ai_detector.load_model()'''
    new_init2 = '''        # Charge l'IA (optionnel) — UNIQUEMENT si activée dans les settings
        ai_ok = False
        self._ai_enabled = self.db.get_setting("ai_enabled", "0") == "1"
        if self._ai_enabled and self.ai_detector.is_available():
            ai_ok = self.ai_detector.load_model()'''
    if old_init2 not in content:
        print("❌ scanner.py : bloc initialize() introuvable. Patch annulé.")
        return False
    content = content.replace(old_init2, new_init2)

    # 3) Vérification dans scan_file()
    old_scan = '''        if result.verdict == Verdict.CLEAN and self.ai_detector._is_loaded:'''
    new_scan = '''        if (result.verdict == Verdict.CLEAN
                and self._ai_enabled
                and self.ai_detector._is_loaded):'''
    if old_scan not in content:
        print("❌ scanner.py : bloc scan_file() introuvable. Patch annulé.")
        return False
    content = content.replace(old_scan, new_scan)

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ scanner.py : garde-fou _ai_enabled ajouté")
    return True


def patch_settings_view():
    """Ajoute un toggle 'IA locale' dans la vue Paramètres (version robuste)."""
    path = os.path.join(BASE_DIR, "mageni_gui", "views", "settings_view.py")
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    if "ai_enabled_var" in content:
        print("✅ settings_view.py : déjà patché")
        return True

    # 1) Ajoute la section IA dans _build() (regex tolérante)
    pattern_build = re.compile(
        r"(        # Sections\n"
        r"        self\._build_protection_section\(content\)\n)"
        r"(        self\._build_general_section\(content\))",
        re.MULTILINE
    )
    replacement_build = (
        r"\1"
        r"        self._build_ai_section(content)   # ⚠️ NOUVEAU\n"
        r"\2"
    )
    new_content, n = pattern_build.subn(replacement_build, content)
    if n == 0:
        print("❌ settings_view.py : bloc _build() introuvable (regex).")
        return False
    content = new_content

    # 2) Ajoute la méthode _build_ai_section() avant _build_verses_section
    marker = "    def _build_verses_section(self, parent):"
    ai_section = '''    def _build_ai_section(self, parent):
        """Section IA locale (désactivée par défaut pour sécurité)."""
        self._section_title(parent, "🤖  Intelligence Artificielle locale")

        card = tk.Frame(parent, bg=Colors.BG_SECONDARY,
                         highlightthickness=1, highlightbackground=Colors.BORDER)
        card.pack(fill="x", padx=Sizes.PADDING_XL, pady=(0, Sizes.PADDING))

        inner = tk.Frame(card, bg=Colors.BG_SECONDARY)
        inner.pack(fill="x", padx=Sizes.PADDING_L, pady=Sizes.PADDING_L)

        # Avertissement clair
        tk.Label(
            inner,
            text="⚠️  ATTENTION : le modèle IA actuel est un prototype entraîné\\n"
                 "sur des données synthétiques. Il génère des FAUX POSITIFS\\n"
                 "massifs (PDF, images, documents...).\\n\\n"
                 "Laissez cette option DÉSACTIVÉE jusqu'à la migration vers\\n"
                 "un modèle entraîné sur données réelles (EMBER/XGBoost).",
            bg=Colors.BG_SECONDARY, fg=Colors.WARNING,
            font=Fonts.BODY_S, wraplength=700, justify="left", anchor="w"
        ).pack(anchor="w", pady=(0, Sizes.PADDING))

        # Toggle
        self.ai_enabled_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            inner, text="Activer la détection par IA (déconseillé)",
            variable=self.ai_enabled_var,
            bg=Colors.BG_SECONDARY, fg=Colors.TEXT,
            activebackground=Colors.BG_SECONDARY,
            selectcolor=Colors.BG_INPUT,
            font=Fonts.BODY,
            relief="flat", bd=0
        ).pack(anchor="w")

'''
    if marker not in content:
        print("❌ settings_view.py : marqueur _build_verses_section introuvable.")
        return False
    content = content.replace(marker, ai_section + marker, 1)

    # 3) Charge la valeur dans refresh() — regex tolérante
    pattern_refresh = re.compile(
        r"(            # Protection\n"
        r"            self\.mode_var\.set\()",
        re.MULTILINE
    )
    replacement_refresh = (
        r"            # IA\n"
        r"            self.ai_enabled_var.set(self.db.get_setting(\"ai_enabled\", \"0\") == \"1\")\n\n"
        r"\1"
    )
    new_content, n = pattern_refresh.subn(replacement_refresh, content)
    if n == 0:
        print("❌ settings_view.py : bloc refresh() introuvable (regex).")
        return False
    content = new_content

    # 4) Sauvegarde dans _save_settings() — regex tolérante
    pattern_save = re.compile(
        r'(            self\.db\.set_setting\("verses_enabled",\s*\n'
        r'\s*"1" if self\.verses_enabled\.get\(\) else "0"\))',
        re.MULTILINE
    )
    replacement_save = (
        r'\1\n'
        r'            self.db.set_setting("ai_enabled",\n'
        r'                                 "1" if self.ai_enabled_var.get() else "0")'
    )
    new_content, n = pattern_save.subn(replacement_save, content)
    if n == 0:
        print("❌ settings_view.py : bloc _save_settings() introuvable (regex).")
        return False
    content = new_content

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ settings_view.py : toggle IA ajouté (version robuste)")
    return True

if __name__ == "__main__":
    print("=" * 60)
    print("🔧 PATCH : Désactivation de l'IA par défaut")
    print("=" * 60)
    ok = True
    ok &= patch_database()
    ok &= patch_scanner()
    ok &= patch_settings_view()
    print("=" * 60)
    if ok:
        print("✅ Patch terminé avec succès")
        sys.exit(0)
    else:
        print("❌ Patch échoué (voir erreurs ci-dessus)")
        sys.exit(1)
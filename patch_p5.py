"""
Patch P5 : Professionnalisation.

1. Nettoie les logs de debug dans app.py
2. Crée le fichier LICENSE (MIT)
3. Ajoute un avertissement dans README.md
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ============================================================================
# 1. NETTOYAGE DES LOGS
# ============================================================================

def clean_logs():
    """Remplace les logger.warning de debug par logger.debug dans app.py."""
    path = os.path.join(BASE_DIR, "mageni_gui", "app.py")
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    # Remplace les logs de debug spécifiques
    replacements = [
        (
            'logger.warning(f"🔍 STATUSBAR : db={db.db_path}")',
            'logger.debug(f"🔍 STATUSBAR : db={db.db_path}")'
        ),
        (
            'logger.warning(f"🔍 STATUSBAR : stats={stats}")',
            'logger.debug(f"🔍 STATUSBAR : stats={stats}")'
        ),
        (
            'logger.warning(f"🔍 STATUSBAR : texte=\'{text_final}\'")',
            'logger.debug(f"🔍 STATUSBAR : texte=\'{text_final}\'")'
        ),
        (
            'logger.warning(f"🔍 Statusbar rafraîchie")',
            'logger.debug(f"🔍 Statusbar rafraîchie")'
        ),
    ]

    count = 0
    for old, new in replacements:
        if old in content:
            content = content.replace(old, new)
            count += 1

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

    print(f"✅ app.py : {count} log(s) de debug nettoyé(s)")
    return count > 0


# ============================================================================
# 2. LICENCE MIT
# ============================================================================

LICENSE_TEXT = """MIT License

Copyright (c) 2026 Mageni Team

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def create_license():
    """Crée le fichier LICENSE (MIT)."""
    path = os.path.join(BASE_DIR, "LICENSE")

    if os.path.exists(path):
        print("✅ LICENSE : existe déjà")
        return True

    with open(path, "w", encoding="utf-8") as f:
        f.write(LICENSE_TEXT)

    print("✅ LICENSE : créé (MIT)")
    return True


# ============================================================================
# 3. AVERTISSEMENT DANS README.md
# ============================================================================

WARNING_TEXT = """
---

## ⚠️ AVERTISSEMENT IMPORTANT

**Mageni Antivirus est un projet éducatif et expérimental.**

Il ne remplace **PAS** un antivirus commercial (Windows Defender, Kaspersky,
Bitdefender, etc.). Il est conçu pour :
- Démontrer des concepts de sécurité (détection, quarantaine, chiffrement)
- Servir de support pédagogique
- Expérimenter avec Python, Tkinter, scikit-learn et la sécurité système

**Ne l'utilisez PAS comme seule protection sur une machine de production.**

L'IA locale est **désactivée par défaut** car le modèle actuel est entraîné
sur des données synthétiques et génère des faux positifs. Elle sera
réactivée après migration vers un modèle entraîné sur données réelles
(EMBER/XGBoost).

**Utilisez Mageni en complément de votre antivirus principal.**
"""


def add_warning_to_readme():
    """Ajoute un avertissement au README.md."""
    path = os.path.join(BASE_DIR, "README.md")

    if not os.path.exists(path):
        print("⚠️ README.md introuvable, ignoré")
        return False

    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    if "AVERTISSEMENT IMPORTANT" in content:
        print("✅ README.md : avertissement déjà présent")
        return True

    # Ajoute à la fin
    content = content.rstrip() + "\n" + WARNING_TEXT

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

    print("✅ README.md : avertissement ajouté")
    return True


# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("🔧 PATCH P5 : Professionnalisation")
    print("=" * 60)

    ok = True
    ok &= clean_logs()
    ok &= create_license()
    ok &= add_warning_to_readme()

    print("=" * 60)
    if ok:
        print("✅ P5 terminée")
        sys.exit(0)
    else:
        print("⚠️ P5 partiellement appliquée (voir ci-dessus)")
        sys.exit(1)
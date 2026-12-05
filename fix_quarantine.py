"""Corrige quarantine.py : remplace XOR par AES-256-GCM (version robuste)."""
import os
import re
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(BASE_DIR, "mageni_core", "protection", "quarantine.py")


def main():
    with open(PATH, "r", encoding="utf-8") as f:
        content = f.read()

    # --- ÉTAT 1 : vérifie si les méthodes XOR sont encore là ---
    has_xor = "_xor_encrypt" in content
    has_aes_const = "MAX_QUARANTINE_SIZE" in content

    print(f"État actuel :")
    print(f"  _xor_encrypt présent  : {has_xor}")
    print(f"  MAX_QUARANTINE_SIZE   : {has_aes_const}")
    print()

    # --- ÉTAPE A : ajoute MAX_QUARANTINE_SIZE si absent ---
    if not has_aes_const:
        # Insère après les imports crypto
        marker = "from mageni_core.utils.crypto_utils import (\n    encrypt_file_content,\n    decrypt_file_content,\n    load_or_create_master_key,\n)"
        if marker not in content:
            # Fallback : cherche la fin de l'import
            marker = "    load_or_create_master_key,\n)"
        if marker not in content:
            print("❌ Impossible de trouver l'import crypto")
            return False

        insert = marker + "\n\n# Taille max d'un fichier à mettre en quarantaine (100 Mo)\nMAX_QUARANTINE_SIZE = 100 * 1024 * 1024"
        content = content.replace(marker, insert, 1)
        print("✅ MAX_QUARANTINE_SIZE ajouté")

    # --- ÉTAPE B : remplace les méthodes XOR par AES ---
    # Pattern : capture tout depuis "def _xor_encrypt" jusqu'à la fin de "_decrypt_file"
    # (jusqu'à "def quarantine_file")
    pattern = re.compile(
        r"    def _xor_encrypt\(self, data: bytes\) -> bytes:.*?"
        r"        return self\._encrypt_file\(source, destination\)  # XOR symétrique\n",
        re.DOTALL
    )

    new_methods = '''    def _encrypt_file(self, source: str, destination: str) -> bool:
        """
        Chiffre un fichier avec AES-256-GCM.

        ⚠️ AES-GCM nécessite de charger tout le fichier en mémoire
        (le tag d'authentification est calculé sur l'ensemble).
        On limite donc la taille à MAX_QUARANTINE_SIZE.

        Args:
            source: Fichier source (en clair)
            destination: Fichier destination (chiffré)

        Returns:
            True si succès
        """
        try:
            # Vérifie la taille
            size = os.path.getsize(source)
            if size > MAX_QUARANTINE_SIZE:
                logger.error(
                    f"❌ Fichier trop gros pour quarantaine AES "
                    f"({size} > {MAX_QUARANTINE_SIZE})"
                )
                return False

            # Lit tout le fichier en mémoire
            with open(source, "rb") as src:
                plaintext = src.read()

            # Chiffre avec la clé maître
            data_dir = os.path.dirname(self.quarantine_dir)
            blob = encrypt_file_content(plaintext, data_dir)

            # Écrit le blob chiffré
            with open(destination, "wb") as dst:
                dst.write(blob)

            return True
        except Exception as e:
            logger.error(f"❌ Erreur de chiffrement AES : {e}")
            return False

    def _decrypt_file(self, source: str, destination: str) -> bool:
        """
        Déchiffre un fichier (AES-GCM ou legacy XOR).

        Détecte automatiquement le format via la signature MAGQ.
        Permet de restaurer les anciens fichiers chiffrés en XOR.
        """
        try:
            with open(source, "rb") as src:
                blob = src.read()

            data_dir = os.path.dirname(self.quarantine_dir)
            plaintext = decrypt_file_content(blob, data_dir)

            with open(destination, "wb") as dst:
                dst.write(plaintext)

            return True
        except Exception as e:
            logger.error(f"❌ Erreur de déchiffrement : {e}")
            return False
'''

    new_content, n = pattern.subn(new_methods, content)
    if n == 0:
        print("❌ Méthodes XOR introuvables (pattern ne matche pas)")
        # Affiche un extrait pour debug
        idx = content.find("_xor_encrypt")
        if idx >= 0:
            print(f"   Extrait autour de _xor_encrypt :")
            print(repr(content[idx:idx+300]))
        return False

    content = new_content
    print(f"✅ Méthodes XOR → AES remplacées ({n} occurrence)")

    # --- ÉTAPE C : vérification finale ---
    if "_xor_encrypt" in content:
        print("❌ _xor_encrypt est toujours présent après patch")
        return False
    if "MAX_QUARANTINE_SIZE" not in content:
        print("❌ MAX_QUARANTINE_SIZE absent après patch")
        return False
    if "encrypt_file_content" not in content:
        print("❌ encrypt_file_content absent")
        return False

    # --- ÉTAPE D : écrit ---
    with open(PATH, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ quarantine.py écrit avec succès")
    return True


if __name__ == "__main__":
    print("=" * 60)
    print("🔧 FIX : quarantine.py (XOR → AES-256-GCM)")
    print("=" * 60)
    ok = main()
    print("=" * 60)
    sys.exit(0 if ok else 1)
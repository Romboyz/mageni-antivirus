"""
Patch : remplacement de XOR par AES-256-GCM dans quarantine.py.

Ce script :
1. Sauvegarde quarantine.py (déjà fait dans backup/)
2. Remplace les imports
3. Remplace _xor_encrypt par un wrapper qui lève une erreur (plus utilisé)
4. Remplace _encrypt_file et _decrypt_file par les versions AES-GCM
5. Ajoute une limite de taille
"""
import os
import re
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(BASE_DIR, "mageni_core", "protection", "quarantine.py")


def main():
    with open(PATH, "r", encoding="utf-8") as f:
        content = f.read()

    if "encrypt_file_content" in content:
        print("✅ quarantine.py : déjà patché")
        return True

    # ----------------------------------------------------------------
    # 1) Remplace l'import
    # ----------------------------------------------------------------
    old_import = (
        "from mageni_core.utils.logger import get_logger\n"
        "from mageni_core.utils.hash_utils import calculate_file_hash\n"
        "from mageni_core.utils.file_utils import is_safe_path, get_file_permissions"
    )
    new_import = (
        "from mageni_core.utils.logger import get_logger\n"
        "from mageni_core.utils.hash_utils import calculate_file_hash\n"
        "from mageni_core.utils.file_utils import is_safe_path, get_file_permissions\n"
        "from mageni_core.utils.crypto_utils import (\n"
        "    encrypt_file_content,\n"
        "    decrypt_file_content,\n"
        ")"
    )
    if old_import not in content:
        print("❌ Import introuvable")
        return False
    content = content.replace(old_import, new_import, 1)

    # ----------------------------------------------------------------
    # 2) Remplace les constantes XOR par les constantes AES
    # ----------------------------------------------------------------
    old_const = '''# Clé de chiffrement XOR
XOR_KEY = b"MAGENI_ANTIVIRUS_2025_SECURE_KEY_V1"

# Taille de lecture par blocs
CHUNK_SIZE = 8192'''
    new_const = '''# Taille max d'un fichier à mettre en quarantaine (100 Mo)
# Au-delà, on refuse (AES-GCM doit tout charger en mémoire)
MAX_QUARANTINE_SIZE = 100 * 1024 * 1024'''
    if old_const not in content:
        print("❌ Constantes XOR introuvables")
        return False
    content = content.replace(old_const, new_const, 1)

    # ----------------------------------------------------------------
    # 3) Remplace _xor_encrypt, _encrypt_file, _decrypt_file
    # ----------------------------------------------------------------
    old_methods = '''    def _xor_encrypt(self, data: bytes) -> bytes:
        """
        Chiffre/déchiffre avec XOR.
        
        ⚠️ Le XOR est POSITIONNEL : `byte ^ XOR_KEY[i % key_len]`.
        On ne peut PAS utiliser bytes.translate() car la table serait
        la même pour toutes les positions.
        """
        key_len = len(XOR_KEY)
        # Génère un flux de clé de la même longueur que les données
        keystream = (XOR_KEY * ((len(data) // key_len) + 1))[:len(data)]
        # XOR byte par byte (via zip, plus rapide que enumerate)
        return bytes(a ^ b for a, b in zip(data, keystream))
    
    def _encrypt_file(self, source: str, destination: str) -> bool:
        """
        Chiffre un fichier par blocs vers la destination.
        
        Args:
            source: Fichier source
            destination: Fichier destination (chiffré)
        
        Returns:
            True si succès
        """
        try:
            with open(source, 'rb') as src, open(destination, 'wb') as dst:
                while True:
                    chunk = src.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    dst.write(self._xor_encrypt(chunk))
            return True
        except Exception as e:
            logger.error(f"❌ Erreur de chiffrement : {e}")
            return False
    
    def _decrypt_file(self, source: str, destination: str) -> bool:
        """Déchiffre un fichier (XOR est symétrique)."""
        return self._encrypt_file(source, destination)  # XOR symétrique'''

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
            return False'''

    if old_methods not in content:
        print("❌ Méthodes _xor_encrypt/_encrypt_file/_decrypt_file introuvables")
        return False
    content = content.replace(old_methods, new_methods, 1)

    # ----------------------------------------------------------------
    # 4) Écrit le résultat
    # ----------------------------------------------------------------
    with open(PATH, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ quarantine.py : AES-256-GCM intégré")
    return True


if __name__ == "__main__":
    print("=" * 60)
    print("🔧 PATCH : AES-256-GCM dans quarantine.py")
    print("=" * 60)
    ok = main()
    print("=" * 60)
    sys.exit(0 if ok else 1)
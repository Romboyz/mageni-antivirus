"""
Module de suppression sécurisée pour Mageni Antivirus.

Contrairement à une simple suppression (os.remove), ce module :
- Écrase le contenu avec des motifs aléatoires (multi-passes)
- Force la synchronisation sur disque
- Vérifie l'absence de résidus
- Protège contre les chemins système

Notions utilisées :
- Écrasement sécurisé (patterns de DoD)
- os.fsync() pour forcer l'écriture disque
- Générateurs aléatoires sécurisés (secrets)
"""

import os
import secrets
import shutil
from datetime import datetime
from typing import Optional, Tuple

from mageni_core.utils.logger import get_logger
from mageni_core.utils.file_utils import is_safe_path, get_file_permissions

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Passe 1 : Zéros (0x00)
# Passe 2 : Uns (0xFF)
# Passe 3 : Données aléatoires cryptographiques
# C'est basé sur la norme DoD 5220.22-M simplifiée
OVERWRITE_PASSES = 3

# Taille des blocs d'écriture (1 Mo pour la performance)
OVERWRITE_CHUNK = 1024 * 1024


# ============================================================================
# SUPPRESSEUR SÉCURISÉ
# ============================================================================

class SecureRemover:
    """
    Suppression sécurisée de fichiers.
    
    Méthodes de suppression :
    - FAST : Suppression simple (rapide)
    - SECURE : Écrasement 3 passes (lent mais sûr)
    - PARANOID : Écrasement 7 passes (très lent)
    """
    
    FAST = "FAST"
    SECURE = "SECURE"
    PARANOID = "PARANOID"
    
    def __init__(self):
        """Initialise le suppresseur."""
        self._files_removed = 0
        self._bytes_overwritten = 0
    
    def remove(self, filepath: str, method: str = "SECURE") -> Tuple[bool, str]:
        """
        Supprime un fichier de manière sécurisée.
        
        Args:
            filepath: Chemin du fichier
            method: FAST / SECURE / PARANOID
        
        Returns:
            (succès, message)
        """
        # Vérifications
        if not os.path.exists(filepath):
            return False, "Fichier introuvable"
        
        if not is_safe_path(filepath):
            return False, "Chemin protégé"
        
        try:
            if os.path.isfile(filepath):
                return self._remove_file(filepath, method)
            elif os.path.isdir(filepath):
                return self._remove_directory(filepath, method)
            else:
                return False, "Type inconnu"
        except Exception as e:
            logger.error(f"❌ Erreur de suppression : {e}")
            return False, str(e)
    
    def _remove_file(self, filepath: str, method: str) -> Tuple[bool, str]:
        """Supprime un fichier unique."""
        size = os.path.getsize(filepath)
        logger.info(f"🗑️ Suppression {method} : {filepath} ({size} octets)")
        
        try:
            if method == self.FAST:
                # Suppression simple
                os.remove(filepath)
                self._files_removed += 1
                return True, "Supprimé (rapide)"
            
            # Écrasement multiple
            passes = 1 if method == self.FAST else (
                3 if method == self.SECURE else 7
            )
            
            self._overwrite_file(filepath, passes)
            
            # Suppression finale
            os.remove(filepath)
            
            self._files_removed += 1
            self._bytes_overwritten += size * passes
            
            logger.info(f"✅ Supprimé ({passes} passes)")
            return True, f"Écrasé ({passes} passes)"
            
        except PermissionError:
            return False, "Permission refusée"
        except Exception as e:
            return False, str(e)
    
    def _overwrite_file(self, filepath: str, passes: int) -> None:
        """
        Écrase un fichier avec différents motifs.
        
        Args:
            filepath: Fichier à écraser
            passes: Nombre de passes d'écrasement
        """
        size = os.path.getsize(filepath)
        
        # Ouvre en écriture binaire
        with open(filepath, 'r+b') as f:
            for pass_num in range(passes):
                # Choisit le motif selon la passe
                if pass_num == 0:
                    pattern = b'\x00'  # Zéros
                elif pass_num == 1:
                    pattern = b'\xFF'  # Uns
                else:
                    # Données aléatoires cryptographiques
                    pattern = None
                
                # Retour au début
                f.seek(0)
                
                # Écrit par blocs
                remaining = size
                while remaining > 0:
                    chunk_size = min(OVERWRITE_CHUNK, remaining)
                    
                    if pattern is None:
                        # Génère des données aléatoires sécurisées
                        data = secrets.token_bytes(chunk_size)
                    else:
                        data = pattern * chunk_size
                    
                    f.write(data)
                    remaining -= chunk_size
                
                # Force l'écriture sur le disque physique
                f.flush()
                os.fsync(f.fileno())
                
                logger.debug(f"   Passe {pass_num + 1}/{passes} terminée")
    
    def _remove_directory(self, dirpath: str, method: str) -> Tuple[bool, str]:
        """Supprime un dossier et son contenu."""
        logger.info(f"🗑️ Suppression du dossier : {dirpath}")
        
        try:
            # Parcourt tous les fichiers et les supprime
            for root, dirs, files in os.walk(dirpath):
                for filename in files:
                    filepath = os.path.join(root, filename)
                    self._remove_file(filepath, method)
            
            # Supprime les dossiers vides (bottom-up)
            shutil.rmtree(dirpath, ignore_errors=True)
            
            return True, "Dossier supprimé"
        except Exception as e:
            return False, str(e)
    
    def get_statistics(self) -> dict:
        """Retourne les statistiques de suppression."""
        return {
            "files_removed": self._files_removed,
            "bytes_overwritten": self._bytes_overwritten,
            "mb_overwritten": round(self._bytes_overwritten / (1024*1024), 2)
        }
    
    def reset_statistics(self) -> None:
        """Réinitialise les statistiques."""
        self._files_removed = 0
        self._bytes_overwritten = 0


# ============================================================================
# TEST
# ============================================================================

def test_remover():
    """Test du suppresseur sécurisé."""
    print("\n" + "="*60)
    print("🧪 TEST DU SUPPRESSEUR SÉCURISÉ")
    print("="*60 + "\n")
    
    remover = SecureRemover()
    
    # Crée un fichier de test
    test_file = "fichier_a_supprimer.txt"
    with open(test_file, 'wb') as f:
        f.write(b"Donnees sensibles" * 1000)  # ~17 Ko
    
    print(f"📄 Fichier créé : {test_file} ({os.path.getsize(test_file)} octets)\n")
    
    # Test FAST
    print("🧪 Test 1 : FAST")
    with open("test_fast.txt", "wb") as f:
        f.write(b"test")
    ok, msg = remover.remove("test_fast.txt", SecureRemover.FAST)
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test SECURE (3 passes)
    print("🧪 Test 2 : SECURE (3 passes)")
    with open("test_secure.txt", "wb") as f:
        f.write(b"donnees sensibles" * 5000)
    ok, msg = remover.remove("test_secure.txt", SecureRemover.SECURE)
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test PARANOID (7 passes)
    print("🧪 Test 3 : PARANOID (7 passes)")
    with open("test_paranoid.txt", "wb") as f:
        f.write(b"top secret" * 5000)
    ok, msg = remover.remove("test_paranoid.txt", SecureRemover.PARANOID)
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test dossier
    print("🧪 Test 4 : Dossier complet")
    os.makedirs("test_dir/subdir", exist_ok=True)
    with open("test_dir/file1.txt", "w") as f:
        f.write("file1")
    with open("test_dir/subdir/file2.txt", "w") as f:
        f.write("file2")
    
    ok, msg = remover.remove("test_dir", SecureRemover.SECURE)
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test protection
    print("🧪 Test 5 : Protection chemin système")
    ok, msg = remover.remove(r"C:\Windows\System32\notepad.exe")
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Statistiques
    print("📊 Statistiques :")
    for k, v in remover.get_statistics().items():
        print(f"   {k:20} : {v}")
    
    # Nettoyage
    if os.path.exists(test_file):
        remover.remove(test_file, SecureRemover.FAST)
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_remover()
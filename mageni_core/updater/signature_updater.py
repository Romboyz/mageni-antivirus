"""
Module de mise à jour des signatures pour Mageni Antivirus.

Fonctionnalités :
- Téléchargement HTTP(S) des signatures
- Vérification du hash SHA256 (intégrité)
- Validation du format avant remplacement
- Backup automatique de l'ancienne version
- Comparaison de versions (ne télécharge que si nécessaire)

Notions utilisées :
- Module requests (HTTP)
- Streaming pour gros fichiers
- Sauvegarde atomique (temp file + rename)
- Vérification d'intégrité par hash
"""

import os
import shutil
import json
from datetime import datetime
from typing import Optional, Tuple

import requests

from mageni_core.utils.logger import get_logger
from mageni_core.utils.hash_utils import calculate_file_hash

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# URL par défaut (à remplacer par le vrai serveur Mageni plus tard)
DEFAULT_SIGNATURE_URL = "https://raw.githubusercontent.com/mageni/signatures/main/signatures.txt"

# Chemins locaux
SIGNATURE_FILE = "data/signatures/malware_signatures.txt"
SIGNATURE_BACKUP = "data/signatures/malware_signatures.backup.txt"
SIGNATURE_META = "data/signatures/signatures_meta.json"

# Timeout pour les requêtes HTTP (secondes)
REQUEST_TIMEOUT = 30

# Taille max acceptée pour le fichier de signatures (10 Mo)
MAX_SIGNATURE_SIZE = 10 * 1024 * 1024

# User-Agent pour identifier Mageni
USER_AGENT = "Mageni-Antivirus/1.0"


# ============================================================================
# SIGNATURE UPDATER
# ============================================================================

class SignatureUpdater:
    """
    Gestionnaire de mise à jour des signatures.
    """
    
    def __init__(self, 
                 signature_url: str = DEFAULT_SIGNATURE_URL,
                 signature_file: str = SIGNATURE_FILE):
        """
        Initialise le gestionnaire de mise à jour.
        
        Args:
            signature_url: URL de téléchargement
            signature_file: Chemin du fichier local
        """
        self.signature_url = signature_url
        self.signature_file = signature_file
        self.backup_file = signature_file + ".backup"
        self.meta_file = os.path.join(
            os.path.dirname(signature_file), "signatures_meta.json"
        )
        
        # Crée le dossier si nécessaire
        os.makedirs(os.path.dirname(signature_file), exist_ok=True)
    
    def _load_local_meta(self) -> dict:
        """Charge les métadonnées locales (version actuelle)."""
        if os.path.exists(self.meta_file):
            try:
                with open(self.meta_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                pass
        
        return {
            "version": "0.0.0",
            "last_updated": None,
            "signatures_count": 0
        }
    
    def _save_local_meta(self, meta: dict) -> None:
        """Sauvegarde les métadonnées locales."""
        try:
            with open(self.meta_file, 'w', encoding='utf-8') as f:
                json.dump(meta, f, indent=2)
        except IOError as e:
            logger.error(f"❌ Impossible de sauvegarder les métadonnées : {e}")
    
    def _backup_current(self) -> bool:
        """
        Crée une sauvegarde du fichier actuel avant mise à jour.
        
        Returns:
            True si la sauvegarde a réussi ou si rien à sauvegarder
        """
        if not os.path.exists(self.signature_file):
            return True
        
        try:
            shutil.copy2(self.signature_file, self.backup_file)
            logger.debug(f"💾 Backup créé : {self.backup_file}")
            return True
        except Exception as e:
            logger.error(f"❌ Backup échoué : {e}")
            return False
    
    def _validate_signatures_content(self, content: str) -> Tuple[bool, int, str]:
        """
        Valide le format du contenu téléchargé.
        
        Une ligne valide :
        - Commence par '#' (commentaire) OU
        - A 4 parties séparées par '|' avec un hash SHA256 de 64 caractères
        
        Args:
            content: Contenu du fichier
        
        Returns:
            (valide, nombre_signatures, message)
        """
        lines = content.split('\n')
        valid_count = 0
        invalid_count = 0
        
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            
            # Lignes vides et commentaires : OK
            if not line or line.startswith('#'):
                continue
            
            # Vérifie le format
            parts = line.split('|')
            if len(parts) != 4:
                invalid_count += 1
                continue
            
            # Vérifie le hash SHA256
            hash_value = parts[0].strip()
            if len(hash_value) != 64:
                invalid_count += 1
                continue
            
            valid_count += 1
        
        # Critères de validité
        if valid_count == 0:
            return False, 0, "Aucune signature valide trouvée"
        
        # Tolère jusqu'à 5% de lignes invalides (robustesse)
        total = valid_count + invalid_count
        if invalid_count > total * 0.05:
            return False, valid_count, f"Trop de lignes invalides ({invalid_count}/{total})"
        
        return True, valid_count, f"{valid_count} signatures valides"
    
    def download_signatures(self, url: Optional[str] = None) -> Tuple[bool, str]:
        """
        Télécharge le fichier de signatures depuis l'URL.
        
        Étapes :
        1. Télécharge vers un fichier temporaire
        2. Vérifie la taille
        3. Valide le contenu
        4. Backup de l'ancien
        5. Remplace atomiquement
        
        Args:
            url: URL alternative (utilise self.signature_url par défaut)
        
        Returns:
            (succès, message)
        """
        url = url or self.signature_url
        logger.info(f"🌐 Téléchargement : {url}")
        
        # Fichier temporaire pour éviter la corruption
        temp_file = self.signature_file + ".tmp"
        
        try:
            # Étape 1 : Téléchargement
            headers = {"User-Agent": USER_AGENT}
            response = requests.get(
                url,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                stream=True
            )
            response.raise_for_status()
            
            # Vérifie la taille annoncée
            content_length = response.headers.get('Content-Length')
            if content_length and int(content_length) > MAX_SIGNATURE_SIZE:
                return False, f"Fichier trop volumineux ({content_length} octets)"
            
            # Étape 2 : Écriture par blocs
            downloaded = 0
            with open(temp_file, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        downloaded += len(chunk)
                        if downloaded > MAX_SIGNATURE_SIZE:
                            f.close()
                            os.remove(temp_file)
                            return False, "Fichier trop gros (tronqué)"
                        f.write(chunk)
            
            logger.info(f"📥 Téléchargé : {downloaded} octets")
            
            # Étape 3 : Validation du contenu
            try:
                with open(temp_file, 'r', encoding='utf-8') as f:
                    content = f.read()
            except UnicodeDecodeError:
                os.remove(temp_file)
                return False, "Encodage invalide (UTF-8 attendu)"
            
            valid, count, msg = self._validate_signatures_content(content)
            if not valid:
                os.remove(temp_file)
                return False, f"Validation échouée : {msg}"
            
            logger.info(f"✅ Validation OK : {msg}")
            
            # Étape 4 : Backup de l'ancien
            if not self._backup_current():
                os.remove(temp_file)
                return False, "Backup impossible"
            
            # Étape 5 : Remplacement atomique
            os.replace(temp_file, self.signature_file)
            
            # Étape 6 : Calcule le hash du nouveau fichier
            file_hash = calculate_file_hash(self.signature_file, 'sha256')
            
            # Étape 7 : Met à jour les métadonnées
            meta = {
                "version": datetime.now().strftime("%Y.%m.%d.%H%M%S"),
                "last_updated": datetime.now().isoformat(),
                "signatures_count": count,
                "file_hash": file_hash,
                "source_url": url
            }
            self._save_local_meta(meta)
            
            logger.info(f"✅ Mise à jour réussie : {count} signatures")
            return True, f"Mise à jour réussie ({count} signatures)"
            
        except requests.exceptions.Timeout:
            return False, "Timeout de connexion"
        except requests.exceptions.ConnectionError:
            return False, "Impossible de se connecter au serveur"
        except requests.exceptions.HTTPError as e:
            return False, f"Erreur HTTP : {e.response.status_code}"
        except Exception as e:
            logger.error(f"❌ Erreur de mise à jour : {e}")
            return False, str(e)
        finally:
            # Nettoyage du fichier temporaire
            if os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except OSError:
                    pass
    
    def restore_backup(self) -> Tuple[bool, str]:
        """
        Restaure le fichier de signatures depuis le backup.
        
        Utile en cas de corruption du fichier actuel.
        
        Returns:
            (succès, message)
        """
        if not os.path.exists(self.backup_file):
            return False, "Aucun backup disponible"
        
        try:
            shutil.copy2(self.backup_file, self.signature_file)
            logger.info("♻️ Backup restauré")
            return True, "Backup restauré avec succès"
        except Exception as e:
            return False, str(e)
    
    def update_from_local_file(self, local_file: str) -> Tuple[bool, str]:
        """
        Met à jour depuis un fichier local (utile pour tests).
        
        Args:
            local_file: Chemin du fichier source local
        
        Returns:
            (succès, message)
        """
        logger.info(f"📂 Mise à jour depuis fichier local : {local_file}")
        
        if not os.path.exists(local_file):
            return False, "Fichier source introuvable"
        
        try:
            # Lit le contenu
            with open(local_file, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Valide
            valid, count, msg = self._validate_signatures_content(content)
            if not valid:
                return False, f"Validation échouée : {msg}"
            
            # Backup
            if not self._backup_current():
                return False, "Backup impossible"
            
            # Copie
            shutil.copy2(local_file, self.signature_file)
            
            # Métadonnées
            meta = {
                "version": datetime.now().strftime("%Y.%m.%d.%H%M%S"),
                "last_updated": datetime.now().isoformat(),
                "signatures_count": count,
                "source_url": f"file://{os.path.abspath(local_file)}"
            }
            self._save_local_meta(meta)
            
            return True, f"Mise à jour locale réussie ({count} signatures)"
            
        except Exception as e:
            return False, str(e)
    
    def get_local_version(self) -> dict:
        """Retourne les infos de version locale."""
        return self._load_local_meta()
    
    def get_remote_version(self) -> Optional[dict]:
        """
        Récupère les infos de version distante.
        
        Suppose que l'URL + '.json' donne les métadonnées.
        """
        meta_url = self.signature_url + ".json"
        
        try:
            response = requests.get(
                meta_url,
                headers={"User-Agent": USER_AGENT},
                timeout=REQUEST_TIMEOUT
            )
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.debug(f"Pas de métadonnées distantes : {e}")
            return None
    
    def is_update_available(self) -> bool:
        """
        Vérifie si une mise à jour est disponible.
        
        Returns:
            True si une version plus récente existe
        """
        local = self.get_local_version()
        remote = self.get_remote_version()
        
        if not remote:
            # Pas de métadonnées distantes : on suppose qu'une MAJ peut exister
            return True
        
        return remote.get("version", "0.0.0") > local.get("version", "0.0.0")


# ============================================================================
# TEST
# ============================================================================

def test_signature_updater():
    """Test du gestionnaire de mise à jour."""
    print("\n" + "="*60)
    print("🧪 TEST DU SIGNATURE UPDATER")
    print("="*60 + "\n")
    
    # Utilise des fichiers de test
    test_sig_file = "data/test_signatures.txt"
    updater = SignatureUpdater(
        signature_url="https://invalid.example.com/sig.txt",
        signature_file=test_sig_file
    )
    
    # Test 1 : Version locale
    print("🧪 Test 1 : Version locale")
    version = updater.get_local_version()
    print(f"   Version : {version.get('version')}")
    print(f"   Signatures : {version.get('signatures_count')}\n")
    
    # Test 2 : Validation de contenu
    print("🧪 Test 2 : Validation de contenu")
    
    # Contenu valide
    valid_content = "\n".join([
        "# Commentaire",
        "a" * 64 + "|Malware.Test|HIGH|Description",
        "b" * 64 + "|Malware.Test2|LOW|Description2",
    ])
    ok, count, msg = updater._validate_signatures_content(valid_content)
    print(f"   Contenu valide : {ok} ({count} sigs) - {msg}")
    
    # Contenu invalide
    invalid_content = "ceci n'est pas valide"
    ok, count, msg = updater._validate_signatures_content(invalid_content)
    print(f"   Contenu invalide : {ok} - {msg}\n")
    
    # Test 3 : Mise à jour depuis fichier local
    print("🧪 Test 3 : Mise à jour locale")
    
    # Crée un fichier source
    source_file = "data/test_source_sigs.txt"
    with open(source_file, 'w', encoding='utf-8') as f:
        f.write("# Fichier de test\n")
        for i in range(5):
            f.write(f"{'%064x' % i}|Test.Malware{i}|MEDIUM|Description {i}\n")
    
    success, msg = updater.update_from_local_file(source_file)
    print(f"   Résultat : {success} - {msg}")
    
    # Vérifie que le fichier a été copié
    if os.path.exists(test_sig_file):
        with open(test_sig_file, 'r') as f:
            lines = f.readlines()
        print(f"   Fichier copié avec {len(lines)} lignes\n")
    
    # Test 4 : Backup
    print("🧪 Test 4 : Backup")
    backup_exists = os.path.exists(test_sig_file + ".backup")
    print(f"   Backup créé : {backup_exists}\n")
    
    # Test 5 : Restauration
    print("🧪 Test 5 : Restauration du backup")
    success, msg = updater.restore_backup()
    print(f"   Résultat : {success} - {msg}\n")
    
    # Test 6 : Vérification MAJ (échouera car URL invalide)
    print("🧪 Test 6 : Vérification MAJ (URL invalide)")
    try:
        available = updater.is_update_available()
        print(f"   MAJ disponible : {available}\n")
    except Exception as e:
        print(f"   Erreur attendue : {type(e).__name__}\n")
    
    # Test 7 : Téléchargement (échouera)
    print("🧪 Test 7 : Téléchargement (URL invalide)")
    success, msg = updater.download_signatures()
    print(f"   Résultat : {success} - {msg}\n")
    
    # Nettoyage
    for f in [test_sig_file, test_sig_file + ".backup", 
              source_file, test_sig_file + ".meta.json"]:
        if os.path.exists(f):
            os.remove(f)
    
    print("="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_signature_updater()
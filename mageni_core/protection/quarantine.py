"""
Module de quarantaine pour Mageni Antivirus.

Isole les fichiers infectés :
- Déplacement sécurisé dans data/quarantine/
- Chiffrement XOR simple (pour empêcher l'exécution)
- Renommage avec extension .quarantine
- Métadonnées JSON pour restauration
- Index central des fichiers en quarantaine

Notions utilisées :
- Chiffrement XOR (réversible, rapide)
- Manipulation de fichiers
- JSON pour la persistance
- UUID pour les identifiants uniques
"""

"""
Module de quarantaine pour Mageni Antivirus.
...
"""

import os
import sys
import json
import shutil
import uuid
from datetime import datetime
from typing import List, Optional, Dict, Any

from mageni_core.utils.logger import get_logger
from mageni_core.utils.hash_utils import calculate_file_hash
from mageni_core.utils.file_utils import is_safe_path, get_file_permissions

logger = get_logger()


# ============================================================================
# RÉSOLUTION ROBUSTE DU DOSSIER DE QUARANTAINE
# ============================================================================

def _resolve_quarantine_dir() -> str:
    """
    Résout le dossier de quarantaine à CHAQUE APPEL.
    
    Cette fonction est appelée à chaque instanciation de QuarantineManager
    pour éviter les problèmes d'ordre de chargement en mode .exe PyInstaller.
    
    Returns:
        Chemin absolu du dossier de quarantaine
    """
    # Méthode 1 : config (si bien initialisé)
    try:
        from config import QUARANTINE_DIR as CONFIG_DIR
        # Vérifie que le chemin est bien absolu (preuve que config est OK)
        if os.path.isabs(CONFIG_DIR):
            return os.path.abspath(CONFIG_DIR)
    except (ImportError, AttributeError):
        pass
    
    # Méthode 2 : résolution manuelle
    if getattr(sys, 'frozen', False):
        # Mode .exe : dossier de l'exécutable
        base = os.path.dirname(sys.executable)
    else:
        # Mode dev : racine du projet
        # quarantine.py est dans mageni_core/protection/
        base = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)
        )))
    
    return os.path.join(base, "data", "quarantine")


# Pour compatibilité : valeur par défaut du paramètre
# (sera RE-RÉSOLUE à chaque instanciation car on passe None par défaut)
QUARANTINE_DIR = _resolve_quarantine_dir()

from mageni_core.utils.crypto_utils import (
    encrypt_file_content,
    decrypt_file_content,
    load_or_create_master_key,
)

# Taille max d'un fichier à mettre en quarantaine (100 Mo)
MAX_QUARANTINE_SIZE = 100 * 1024 * 1024

# Taille de lecture par blocs
CHUNK_SIZE = 8192


# ============================================================================
# CLASSE QUARANTINE MANAGER
# ============================================================================

class QuarantineManager:
    """
    Gestionnaire de quarantaine.
    
    Responsabilités :
    - Mettre en quarantaine un fichier infecté
    - Lister les fichiers en quarantaine
    - Restaurer un fichier (si faux positif)
    - Supprimer définitivement un fichier en quarantaine
    """
    
    def __init__(self, quarantine_dir: str = None):
        """
        Initialise le gestionnaire de quarantaine.
        
        Args:
            quarantine_dir: Dossier de stockage (défaut: résolu dynamiquement)
        """
        # Résout le chemin à CHAQUE instanciation (crucial pour PyInstaller)
        if quarantine_dir is None:
            quarantine_dir = _resolve_quarantine_dir()
        
        # Force un chemin ABSOLU
        self.quarantine_dir = os.path.abspath(quarantine_dir)
        self.index_file = os.path.join(self.quarantine_dir, "index.json")
        
        # Crée le dossier de quarantaine s'il n'existe pas
        os.makedirs(self.quarantine_dir, exist_ok=True)
        
        # Charge ou crée l'index
        self._index: Dict[str, Any] = self._load_index()
        
        logger.info(f"🔒 Quarantaine initialisée : {self.quarantine_dir}")
        logger.info(f"   Index : {self.index_file}")
        logger.info(f"   Fichiers en quarantaine : {len(self._index.get('items', {}))}")
    
    def _load_index(self) -> Dict[str, Any]:
        """Charge l'index JSON depuis le disque."""
        if os.path.exists(self.index_file):
            try:
                # utf-8-sig gère le BOM automatiquement
                with open(self.index_file, 'r', encoding='utf-8-sig') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError) as e:
                logger.error(f"❌ Index corrompu, recréation : {e}")
        
        return {
            "version": "1.0",
            "created": datetime.now().isoformat(),
            "items": {}
        }
    
    def _save_index(self) -> None:
        """Sauvegarde l'index JSON sur le disque."""
        try:
            with open(self.index_file, 'w', encoding='utf-8') as f:
                json.dump(self._index, f, indent=2, ensure_ascii=False)
        except IOError as e:
            logger.error(f"❌ Impossible de sauvegarder l'index : {e}")
    
    def _encrypt_file(self, source: str, destination: str) -> bool:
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
    
    def quarantine_file(self, filepath: str, threat_info) -> Optional[str]:
        """
        Met un fichier en quarantaine.
        
        Étapes :
        1. Vérifie que le chemin est sûr
        2. Calcule le hash original (pour vérification)
        3. Génère un ID unique (UUID)
        4. Chiffre le fichier vers la quarantaine
        5. Supprime l'original
        6. Enregistre les métadonnées dans l'index
        
        Args:
            filepath: Chemin du fichier à mettre en quarantaine
            threat_info: Informations sur la menace (ThreatInfo ou AnalysisResult)
        
        Returns:
            ID de quarantaine (UUID) ou None si échec
        """
        logger.info(f"🔒 Mise en quarantaine : {filepath}")
        
        # Vérifications
        if not os.path.exists(filepath):
            logger.error(f"❌ Fichier introuvable : {filepath}")
            return None
        
        if not is_safe_path(filepath):
            logger.error(f"🛡️ Chemin protégé : {filepath}")
            return None
        
        try:
            # Calcule le hash AVANT de déplacer
            original_hash = calculate_file_hash(filepath, 'sha256')
            
            # Récupère la taille
            original_size = os.path.getsize(filepath)
            
            # Génère un ID unique
            quarantine_id = str(uuid.uuid4())
            
            # Nom du fichier en quarantaine
            original_name = os.path.basename(filepath)
            quarantine_filename = f"{quarantine_id}.quarantine"
            quarantine_path = os.path.join(self.quarantine_dir, quarantine_filename)
            
            # Chiffre et déplace
            if not self._encrypt_file(filepath, quarantine_path):
                logger.error(f"❌ Échec du chiffrement : {filepath}")
                return None
            
            # Supprime le fichier original
            try:
                os.remove(filepath)
            except Exception as e:
                # Si on ne peut pas supprimer, on supprime le fichier chiffré
                os.remove(quarantine_path)
                logger.error(f"❌ Impossible de supprimer l'original : {e}")
                return None
            
            # Enregistre les métadonnées
            entry = {
                "id": quarantine_id,
                "original_path": os.path.abspath(filepath),
                "original_name": original_name,
                "original_size": original_size,
                "original_hash": original_hash,
                "quarantine_path": quarantine_path,
                "quarantine_date": datetime.now().isoformat(),
                "threat_name": getattr(threat_info, 'malware_name', 'Unknown'),
                "threat_level": getattr(threat_info, 'threat_level', 'UNKNOWN'),
                "threat_description": getattr(threat_info, 'description', ''),
                "restored": False
            }
            
            self._index["items"][quarantine_id] = entry
            self._save_index()

                        # Synchronise avec la base SQLite (pour les stats)
            try:
                from mageni_core.management.database import Database
                db = Database()
                db.add_quarantine_entry(
                    quarantine_id=quarantine_id,
                    original_path=os.path.abspath(filepath),
                    original_name=original_name,
                    original_size=original_size,
                    original_hash=original_hash or "",
                    threat_name=entry["threat_name"],
                    threat_level=entry["threat_level"]
                )
            except Exception as e:
                logger.warning(f"⚠️ Sync DB quarantaine échouée : {e}")
            
            logger.info(f"✅ Mis en quarantaine : {original_name} (ID: {quarantine_id[:8]}...)")
            return quarantine_id
            
        except Exception as e:
            logger.error(f"❌ Erreur lors de la quarantaine : {e}")
            return None
    
    def list_quarantined(self) -> List[Dict[str, Any]]:
        """Liste tous les fichiers en quarantaine (recharge depuis le disque)."""
        # Recharge l'index depuis le disque
        self._index = self._load_index()
        return list(self._index.get("items", {}).values())
    
    def get_item(self, quarantine_id: str) -> Optional[Dict[str, Any]]:
        """Récupère les infos d'un élément par son ID."""
        return self._index["items"].get(quarantine_id)
    
    def restore_file(self, quarantine_id: str, 
                     restore_path: Optional[str] = None) -> bool:
        """
        Restaure un fichier depuis la quarantaine (faux positif).
        
        Args:
            quarantine_id: ID de l'élément en quarantaine
            restore_path: Chemin de restauration (défaut : original)
        
        Returns:
            True si succès
        """
        logger.info(f"♻️ Restauration : {quarantine_id[:8]}...")
        
        entry = self.get_item(quarantine_id)
        if not entry:
            logger.error(f"❌ ID introuvable : {quarantine_id}")
            return False
        
        quarantine_path = entry["quarantine_path"]
        if not os.path.exists(quarantine_path):
            logger.error(f"❌ Fichier quarantaine introuvable : {quarantine_path}")
            return False
        
        # Destination
        destination = restore_path or entry["original_path"]
        
        # Vérifie que la destination est sûre
        if not is_safe_path(destination):
            logger.error(f"🛡️ Destination protégée : {destination}")
            return False
        
        # Crée le dossier parent si nécessaire
        dest_dir = os.path.dirname(destination)
        if dest_dir and not os.path.exists(dest_dir):
            os.makedirs(dest_dir, exist_ok=True)
        
        # Déchiffre vers la destination
        if not self._decrypt_file(quarantine_path, destination):
            logger.error(f"❌ Échec du déchiffrement")
            return False
        
        # Vérifie l'intégrité si on a le hash
        if entry.get("original_hash"):
            restored_hash = calculate_file_hash(destination, 'sha256')
            if restored_hash != entry["original_hash"]:
                logger.warning(f"⚠️ Hash différent après restauration !")
        
        # Supprime le fichier chiffré
        os.remove(quarantine_path)
        
        # Met à jour l'index
        entry["restored"] = True
        entry["restored_date"] = datetime.now().isoformat()
        entry["restored_path"] = destination
        
        # Option : supprimer l'entrée de l'index
        # Pour l'historique, on la garde
        self._save_index()
        
        logger.info(f"✅ Fichier restauré : {destination}")
        return True
    
    def delete_permanently(self, quarantine_id: str, 
                            method: str = "SECURE") -> bool:
        """
        Supprime définitivement un fichier en quarantaine.
        
        Utilise SecureRemover pour un effacement multi-passes
        (impossible à récupérer par forensique).
        
        Args:
            quarantine_id: ID de l'élément
            method: 'FAST', 'SECURE' (défaut) ou 'PARANOID'
        
        Returns:
            True si succès
        """
        logger.info(f"🗑️ Suppression définitive ({method}) : {quarantine_id[:8]}...")
        
        entry = self.get_item(quarantine_id)
        if not entry:
            logger.error(f"❌ ID introuvable")
            return False
        
        quarantine_path = entry["quarantine_path"]
        
        # Supprime avec SecureRemover
        if os.path.exists(quarantine_path):
            try:
                from mageni_core.protection.remover import SecureRemover
                remover = SecureRemover()
                ok, msg = remover.remove(quarantine_path, method)
                if not ok:
                    logger.error(f"❌ Échec suppression sécurisée : {msg}")
                    return False
            except Exception as e:
                logger.error(f"❌ Erreur SecureRemover : {e}")
                return False
        
        # Supprime de l'index
        del self._index["items"][quarantine_id]
        self._save_index()

        # Sync DB
        try:
            from mageni_core.management.database import Database
            db = Database()
            # Marque comme traité (on ne peut pas supprimer sans casser l'historique)
            db.mark_restored(quarantine_id)
        except Exception:
            pass
        
        logger.info(f"✅ Supprimé définitivement ({method})")
        return True
    
    def get_statistics(self) -> dict:
        """Statistiques de la quarantaine."""
        items = self._index.get("items", {})
        active = sum(1 for i in items.values() if not i.get("restored"))
        restored = sum(1 for i in items.values() if i.get("restored"))
        
        return {
            "total": len(items),
            "active": active,
            "restored": restored,
            "directory": self.quarantine_dir
        }


# ============================================================================
# TEST
# ============================================================================

def test_quarantine():
    """Test du gestionnaire de quarantaine."""
    print("\n" + "="*60)
    print("🧪 TEST DU GESTIONNAIRE DE QUARANTAINE")
    print("="*60 + "\n")
    
    manager = QuarantineManager()
    
    # Classe ThreatInfo simulée
    class FakeThreat:
        def __init__(self):
            self.malware_name = "Test.Malware"
            self.threat_level = "HIGH"
            self.description = "Menace de test"
    
    # Crée un fichier infecté
    test_file = "fichier_infecte.txt"
    with open(test_file, 'w') as f:
        f.write("Je suis un fichier infecté !")
    
    print(f"📄 Fichier créé : {test_file}\n")
    
    # Met en quarantaine
    qid = manager.quarantine_file(test_file, FakeThreat())
    
    if qid:
        print(f"✅ Mis en quarantaine (ID: {qid[:8]}...)\n")
        
        # Vérifie que l'original est supprimé
        print(f"📂 Fichier original existe : {os.path.exists(test_file)}")
        
        # Liste
        items = manager.list_quarantined()
        print(f"📋 Fichiers en quarantaine : {len(items)}")
        for item in items:
            print(f"   - {item['original_name']} (menace: {item['threat_name']})")
        
        # Statistiques
        print(f"\n📊 Statistiques :")
        for k, v in manager.get_statistics().items():
            print(f"   {k:15} : {v}")
        
        # Restaure
        print(f"\n♻️  Test de restauration...")
        if manager.restore_file(qid, "restored_file.txt"):
            print(f"✅ Fichier restauré : restored_file.txt")
            with open("restored_file.txt", 'r') as f:
                print(f"   Contenu : {f.read()}")
            os.remove("restored_file.txt")
    
    # Nettoyage
    print(f"\n🗑️  Nettoyage...")
    for item in manager.list_quarantined():
        if not item.get("restored"):
            manager.delete_permanently(item["id"])
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_quarantine()
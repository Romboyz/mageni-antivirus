import os
# Module de detection par signatures pour Mageni Antivirus ( pour la detection des menaces)

# typing : Pour les annotations de type
from typing import Dict, Optional, List, Tuple

# Import de nos modules mageni
from mageni_core.utils.logger import get_logger
from mageni_core.utils.hash_utils import calculate_file_hash
from mageni_core.utils.file_utils import is_safe_path

# Recuperation du logger
logger = get_logger()

# CLASSES DE DONNEES
# Represente les information sur une menace detecter
class ThreatInfo:
    """
    Représente les informations sur une menace détectée.
    """
    
    VALID_LEVELS = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'}
    
    def __init__(self, hash_value: str, malware_name: str, 
                 threat_level: str, description: str, filepath: str = ""):
        """
        Initialise une information de menace.
        """
        self.hash_value = hash_value.lower()
        self.malware_name = malware_name
        self.description = description
        self.filepath = filepath
        
        # Normalisation robuste du niveau de menace
        if threat_level is None:
            normalized = 'MEDIUM'
        else:
            # strip() enlève les espaces, upper() met en majuscules
            normalized = str(threat_level).strip().upper()
        
        # Validation
        if normalized in self.VALID_LEVELS:
            self.threat_level = normalized
        else:
            logger.warning(f"⚠️ Niveau invalide '{threat_level}' pour {malware_name}, défini à MEDIUM")
            self.threat_level = 'MEDIUM'
    
    def __str__(self) -> str:
        return (f"🦠 {self.malware_name} [{self.threat_level}]\n"
                f"   Hash : {self.hash_value}\n"
                f"   Description : {self.description}")
    
    def to_dict(self) -> dict:
        return {
            'hash': self.hash_value,
            'name': self.malware_name,
            'level': self.threat_level,
            'description': self.description,
            'filepath': self.filepath
        }

# DETECTEUR DE SIGNATURES

class SignatureDetector: # Detecteur de manaces par signatures

    def __init__(self): # Initialisation du detecteur de signature

        # Detecteur de signatures : hash -> ThreaInfo
        self._signatures: Dict[str, ThreatInfo] = {}

        # Statistiques
        self._is_loaded = False

    @property
    def total_signatures(self) -> int: # Retourne le nombre total de signatures charger

        return len(self._signatures)

    @property
    def is_loaded(self) -> bool: # Verifie si la base de signature est charger

        return self._is_loaded

    def load_signatures(self, signature_file: str = None) -> bool:
        """
        Charge les signatures depuis le fichier texte principal ET depuis
        le fichier de hachages prx-sd (MalwareBazaar) si présent.

        Formats supportés :
        - Format pipe (historique) : HASH|NOM|NIVEAU|DESCRIPTION
        - Format espace (prx-sd) : HASH NOM_DU_MALWARE
        """
        if signature_file is None:
            try:
                from config import SIGNATURE_FILE
                signature_file = SIGNATURE_FILE
            except ImportError:
                signature_file = "data/signatures/malware_signatures.txt"

        logger.info(f"📂 Chargement des signatures depuis : {signature_file}")

        loaded_count = 0
        error_count = 0

        try:
            # --- 1. Chargement du fichier principal (format pipe) ---
            with open(signature_file, 'r', encoding='utf-8') as file:
                for line_number, line in enumerate(file, 1):
                    line = line.strip()

                    if not line or line.startswith('#'):
                        continue

                    try:
                        parts = line.split('|')
                        if len(parts) != 4:
                            logger.warning(
                                f"⚠️ Ligne {line_number} ignorée : "
                                f"{len(parts)} parties au lieu de 4"
                            )
                            error_count += 1
                            continue

                        hash_value = parts[0].strip()
                        malware_name = parts[1].strip()
                        threat_level = parts[2].strip()
                        description = parts[3].strip()

                        if len(hash_value) != 64:
                            error_count += 1
                            continue

                        threat = ThreatInfo(
                            hash_value=hash_value,
                            malware_name=malware_name,
                            threat_level=threat_level,
                            description=description
                        )
                        self._signatures[hash_value.lower()] = threat
                        loaded_count += 1

                    except Exception as e:
                        logger.error(f"❌ Erreur ligne {line_number} : {e}")
                        error_count += 1

            logger.info(
                f"✅ Signatures principales chargées : {loaded_count} "
                f"(erreurs : {error_count})"
            )

        except FileNotFoundError:
            logger.error(f"❌ Fichier introuvable : {signature_file}")
        except PermissionError:
            logger.error(f"🔒 Permission refusée : {signature_file}")
        except Exception as e:
            logger.error(f"❌ Erreur inattendue : {e}")

        # --- 2. Chargement du fichier prx-sd (format espace) ---
        prx_file = "data/signatures/prx/malwarebazaar.txt"
        prx_loaded = 0

        if os.path.exists(prx_file):
            logger.info(f"📂 Chargement des signatures prx-sd : {prx_file}")
            try:
                with open(prx_file, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue

                        # Format : "hash malware_name" (séparé par espace)
                        parts = line.split(maxsplit=1)
                        if len(parts) < 2:
                            continue

                        hash_val = parts[0].strip().lower()
                        name = parts[1].strip()

                        if len(hash_val) != 64:
                            continue

                        # N'écrase pas une signature existante (priorité au fichier principal)
                        if hash_val not in self._signatures:
                            self._signatures[hash_val] = ThreatInfo(
                                hash_value=hash_val,
                                malware_name=name,
                                threat_level="HIGH",
                                description="Signature prx-sd (MalwareBazaar)"
                            )
                            prx_loaded += 1

                logger.info(f"✅ Signatures prx-sd chargées : {prx_loaded}")
            except Exception as e:
                logger.error(f"❌ Erreur chargement prx-sd : {e}")
        else:
            logger.info(f"ℹ️ Fichier prx-sd non trouvé : {prx_file}")

        # --- 3. Mise à jour des stats ---
        self._is_loaded = True
        logger.info(
            f"✅ Total signatures chargées : {len(self._signatures)} "
            f"(principal: {loaded_count}, prx-sd: {prx_loaded})"
        )

        return True

    def update_prx_signatures(self, url: str = None) -> bool:
        """
        Télécharge le fichier de hachages prx-sd (MalwareBazaar)
        et recharge les signatures.

        Args:
            url: URL alternative (défaut: dépôt GitHub officiel)

        Returns:
            True si la mise à jour a réussi
        """
        import requests
        import os

        if url is None:
            url = (
                "https://raw.githubusercontent.com/openprx/"
                "prx-sd-signatures/main/hashes/sha256/malwarebazaar.txt"
            )

        prx_file = "data/signatures/prx/malwarebazaar.txt"
        os.makedirs(os.path.dirname(prx_file), exist_ok=True)
        temp_file = prx_file + ".tmp"

        logger.info(f"🌐 Téléchargement des signatures prx-sd depuis : {url}")

        try:
            response = requests.get(url, timeout=30, stream=True)
            response.raise_for_status()

            # Écrit par blocs
            with open(temp_file, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)

            # Remplace atomiquement
            os.replace(temp_file, prx_file)

            logger.info(f"✅ Fichier prx-sd téléchargé : {prx_file}")

            # Recharge les signatures
            return self.reload_signatures()

        except requests.exceptions.RequestException as e:
            logger.error(f"❌ Erreur téléchargement prx-sd : {e}")
            if os.path.exists(temp_file):
                os.remove(temp_file)
            return False
        except Exception as e:
            logger.error(f"❌ Erreur inattendue : {e}")
            if os.path.exists(temp_file):
                os.remove(temp_file)
            return False

    def check_file(self, filepath: str) -> Optional[ThreatInfo]:
        """
        Vérifie si un fichier correspond à une signature connue.
        """
        if not self._is_loaded:
            logger.error("❌ Base de signatures non chargée !")
            return None
        
        logger.debug(f"🔍 Analyse par signature : {filepath}")
        file_hash = calculate_file_hash(filepath, 'sha256')
        
        if file_hash is None:
            logger.warning(f"⚠️ Hash impossible : {filepath}")
            return None
        
        # Cherche dans la base
        if file_hash in self._signatures:
            threat = self._signatures[file_hash]
            threat.filepath = filepath
            logger.warning(
                f"⚠️ MENACE DÉTECTÉE : {threat.malware_name} dans {filepath}"
            )
            return threat
        
        logger.debug(f"✅ Fichier sain : {filepath}")
        return None
    
    def check_hash(self, hash_value: str) -> Optional[ThreatInfo]: # Verifie directement un hash dans la base de signatures

        if not self._is_loaded:
            logger.error("❌ Base de signatures non chargée !")
            return None

        # Normalise le hash (minuscules)
        hash_value = hash_value.lower()

        # Rechercher dans le dictionnaire
        return self._signatures.get(hash_value)

    def get_threat_level(self, filepath: str) -> str: # Retourne le niveau de menace d'un fichier

        threat = self.check_file(filepath)
        if threat:
            return threat.threat_level
        return 'CLEAN'

    def is_infected(self, filepath: str) -> bool: # Verifie rapidement si un fichier est infecter

        return self.check_file(filepath) is not None

    def get_statistics(self) -> dict:
        """
        Retourne des statistiques sur la base de signatures.
        
        Source de vérité : le dictionnaire _signatures (pas de compteur séparé).
        Cela garantit que les stats sont TOUJOURS cohérentes avec les données.
        """
        stats = {
            # Source de vérité : taille du dictionnaire
            'total_signatures': len(self._signatures),
            'is_loaded': self._is_loaded,
            'threat_levels': {
                'CRITICAL': 0,
                'HIGH': 0,
                'MEDIUM': 0,
                'LOW': 0
            }
        }
        
        # Compte par niveau de menace
        for threat in self._signatures.values():
            if threat.threat_level in stats['threat_levels']:
                stats['threat_levels'][threat.threat_level] += 1
        
        return stats

    def reload_signatures(self, signature_file: str = "data/signatures/malware_signatures.txt") -> bool: # Recharge les signatures( utilie apres mise a jour )

        logger.info("🔄 Rechargement des signatures...")

        # Vide le dictionnaire actuel
        self._signatures.clear()
        self._is_loaded = False

        # Recharge depuis le fichier
        return self.load_signatures(signature_file)

# FONCTION DE TEST

def test_signature_detector():
    """
    Fonction de test pour vérifier le détecteur de signatures.
    """
    print("\n" + "="*60)
    print("🧪 TEST DU DÉTECTEUR DE SIGNATURES")
    print("="*60 + "\n")
    
    # Test 1 : Création du détecteur
    print("📦 Test 1 : Création du détecteur")
    detector = SignatureDetector()
    print(f"   ✅ Détecteur créé")
    print(f"   Signatures chargées : {detector.is_loaded}")
    print(f"   Total signatures : {detector.total_signatures}\n")
    
    # Test 2 : Chargement des signatures
    print("📂 Test 2 : Chargement des signatures")
    success = detector.load_signatures()
    print(f"   Chargement réussi : {success}")
    print(f"   Total signatures : {detector.total_signatures}")
    print(f"   Base chargée : {detector.is_loaded}\n")
    
    # Test 3 : Statistiques
    print("📊 Test 3 : Statistiques de la base")
    stats = detector.get_statistics()
    print(f"   Total : {stats['total_signatures']}")
    print(f"   Par niveau :")
    for level, count in stats['threat_levels'].items():
        print(f"      {level:10} : {count}")
    print()
    
    # Test 4 : Création d'un fichier de test EICAR
    print("🦠 Test 4 : Test avec le fichier EICAR")
    
    # Le fichier EICAR est un standard de test
    eicar_string = r'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    eicar_file = "eicar_test.com"
    
    # Crée le fichier EICAR
    with open(eicar_file, 'w', encoding='utf-8') as f:
        f.write(eicar_string)
    print(f"   Fichier EICAR créé : {eicar_file}")
    
    # Test de détection
    threat = detector.check_file(eicar_file)
    if threat:
        print(f"   ✅ Menace détectée !")
        print(f"   Nom : {threat.malware_name}")
        print(f"   Niveau : {threat.threat_level}")
        print(f"   Description : {threat.description}")
    else:
        print(f"   ℹ️ Aucune menace détectée (normal si pas dans la base)")
    
    # Affiche le hash du fichier EICAR
    from mageni_core.utils.hash_utils import calculate_file_hash
    eicar_hash = calculate_file_hash(eicar_file, 'sha256')
    print(f"   Hash SHA256 : {eicar_hash}\n")
    
    # Test 5 : Vérification d'un fichier sain
    print("✅ Test 5 : Vérification d'un fichier sain")
    test_file = "test_safe.txt"
    with open(test_file, 'w', encoding='utf-8') as f:
        f.write("Ceci est un fichier totalement inoffensif.")
    
    threat = detector.check_file(test_file)
    if threat:
        print(f"   ❌ Faux positif ! (problème)")
    else:
        print(f"   ✅ Fichier sain confirmé\n")
    
    # Test 6 : Recherche par hash
    print("🔍 Test 6 : Recherche directe par hash")
    # Cherche le hash EICAR directement
    if eicar_hash:
        threat = detector.check_hash(eicar_hash)
        if threat:
            print(f"   ✅ Trouvé par hash : {threat.malware_name}")
        else:
            print(f"   ℹ️ Hash non trouvé dans la base\n")
    
    # Nettoyage
    import os
    if os.path.exists(eicar_file):
        os.remove(eicar_file)
        print(f"🗑️ Fichier EICAR supprimé")
    if os.path.exists(test_file):
        os.remove(test_file)
        print(f"🗑️ Fichier de test supprimé")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS AVEC SUCCÈS !")
    print("="*60 + "\n")


# ============================================================================
# POINT D'ENTRÉE
# ============================================================================

if __name__ == "__main__":
    test_signature_detector()

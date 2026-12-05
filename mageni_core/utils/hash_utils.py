
# Module de calcul de hash cryptographique pour Mageni Antivirus.

import hashlib
import os

# Pour les annotation de type
from typing import List, Optional, Tuple

# Importation de notre Logger Mageni (fonction get_logger)
from mageni_core.utils.logger import get_logger

# Recuperation du Logger pour ce module
logger = get_logger()
# Taille des blocs de lecture en octets (8 kilo-octets)
BLOCK_SIZE = 8192
# Types de hash supporter avec leurs tailles en bits
SUPPORTED_HASH_TYPES = {
    'md5': hashlib.md5,
    'sha1': hashlib.sha1,
    'sha256': hashlib.sha256
}

# FONCTIONS DE CALCUL DE HASH

def calculate_file_hash(filepath: str, algorithm: str = 'sha256')-> Optional[str]:
    # filepath : fichier a analyser, algorithm : Algorithme de hash ('md5', 'sha1', ou 'sha256')
    # Verification 1: l'algorithme demander existe-il ?
    if algorithm not in SUPPORTED_HASH_TYPES:
        logger.error(f"❌ Algorithme non supporté : {algorithm}")
        logger.info(f"📋 Algorithmes disponibles : {list(SUPPORTED_HASH_TYPES.keys())}")
        return None
    
    # Verification 2: le fichier existe t-il ?
    if not os.path.exists(filepath):
        logger.error(f"❌ Fichier introuvable : {filepath}")
        return None
    
    # Verification 3: est ce vraiment un fichier (pas un dossier ou autre) ?
    if not os.path.isfile(filepath):
        logger.error(f"❌ Le chemin n'est pas un fichier : {filepath}")
        return None
    
    try:
        # Cree l'objet du hash avec l'agorithme choisi
        hash_object = SUPPORTED_HASH_TYPES[algorithm]()

        # Ouvre le fichier en mde Lecture binaire ('rb')
        with open(filepath, 'rb') as file:

            # Boucle de lecture par block
            while True:
                # Lit un bloc de donnees
                data = file.read(BLOCK_SIZE)

                # Si plus de donnees a lire, on sort de la boucle
                if not data:
                    break
                # Met a jour le hash avec le nouveau bloc
                hash_object.update(data)

        # Recupere le hash final en hexadecimal
        hash_value = hash_object.hexdigest()

        logger.debug(f"✅ Hash calculé : {os.path.basename(filepath)}->{hash_value[:16]}...")
        return hash_value


    except PermissionError:
        # Erreur specifique : on n'a pas le droit de lire le fichier
        logger.error(f"🔒 Permission refusée pour : {filepath}")
        return None

    except IOError as e:
        # Erreur d'entree/sortie (disque endommager, etc.)
        logger.error(f"💾 Erreur de lecture pour {filepath} : {e}")
        return None

    except Exception as e:
        # Erreur inattendue (on capture tout par securiter)
        logger.error(f"❌ Erreur inattendue pour {filepath} : {e}")
        return None

def calculate_multiple_hashes(filepath: str) -> dict:
    # Calcule plusieurs types de hash pour un même fichier.
    logger.debug(f"🔍 Calcul multi-hash pour : {os.path.basename(filepath)}")
    # Dictionnaire pour stocker les resultats
    hashes = {}
    # Calcule chaque type de hash
    for algorithm in SUPPORTED_HASH_TYPES:
        hash_value = calculate_file_hash(filepath, algorithm)
        if hash_value:
            hashes[algorithm] = hash_value
        else:
            # Si un hash echoue, on le note mais on continu
            hashes[algorithm] = None
            logger.warning(f"⚠️ Échec du hash {algorithm} pour {filepath}")

    return hashes

def calculate_text_hash(text: str, algorithm: str = 'sha256') -> str:
    # Calcule le hash d'une chaîne de caractères.
    # Verifie que l'algorithme est supporter
    if algorithm not in SUPPORTED_HASH_TYPES:
        logger.error(f"❌ Algorithme non supporté : {algorithm}")
        return
    
    # Cree l'objet de hash
    hash_object = SUPPORTED_HASH_TYPES[algorithm]()

    # Encode le texte en bytes (UTF-8) et met a jour le hash
    hash_object.update(text.encode('utf-8'))

    # Retourne le hash en hexadecimal
    return hash_object.hexdigest()

# FONCTION DE VERIFICATION

def verify_file_hash(filepath: str, expected_hash: str, algorithm: str = 'sha256') -> bool:
    # Vérifie si le hash d'un fichier correspond au hash attendu.
    logger.debug(f"🔍 Vérification intégrité : {os.path.basename(filepath)}")

    # Calculer le hash actuel du fichier
    actual_hash = calculate_file_hash(filepath, algorithm)

    # Verifie si le calcule a reussi
    if actual_hash is None:
        return False
    
    # Compare les hash (insensible a la casse)
    is_valid = actual_hash.lower() == expected_hash.lower()

    if is_valid:
        logger.debug(f"✅ Intégrité vérifiée : {os.path.basename(filepath)}")
    else:
        logger.warning(f"⚠️ Hash différent ! Attendu: {expected_hash[:16]}..., Actuel: {actual_hash[:16]}...")
    return is_valid

# FONCTIONS UTILITAIRES

def get_file_info(filepath: str) -> dict:  #recupere les info de base d'un fichier avec ses hash

    info = {
        'path' : filepath,
        'name' : os.path.basename(filepath),
        'exists' : os.path.exists(filepath),
        'hashes' : None
    }

    if info['exists'] and os.path.isfile(filepath):
        # Taille du fichier en octets
        info['size'] = os.path.getsize(filepath)
        # Calcule les hash
        info['hashes'] = calculate_multiple_hashes(filepath)
    
    return info

# FONCTION DE TEST

def test_hash_utils(): #test pour verifier le bon fonctionnement
    
    print("\n" + "="*60)
    print("🧪 TEST DU MODULE DE CALCUL DE HASH")
    print("="*60 + "\n")

    # Test 1 : hash d'un texte simple
    print("📝 Test 1 : Hash de texte")
    test_text = "Mageni Antivirus"
    text_hash = calculate_text_hash(test_text)
    print(f"   Texte : '{test_text}'")
    print(f"   Hash SHA256 : {text_hash}")
    print(f"   Longueur : {len(text_hash)} caractères\n")

    # Test 2 : Création d'un fichier de test
    print("📁 Test 2 : Hash de fichier")
    test_file = "test_file.txt"

    # Crée un fichier de test avec un contenu connu
    with open(test_file, 'w', encoding='utf-8') as f:
        f.write("Ceci est un fichier de test pour Mageni Antivirus.\n")
        f.write("Ligne 2 du fichier de test.\n")
        f.write("Ligne 3 pour tester le calcul de hash.\n")

    print(f"   Fichier créé : {test_file}")
    
    # Test 3 : Calcul de plusieurs types de hash
    print("\n🔐 Test 3 : Multi-hash")
    hashes = calculate_multiple_hashes(test_file)
    for algo, hash_value in hashes.items():
        if hash_value:
            print(f"   {algo.upper():8} : {hash_value}")
    
    # Test 4 : Vérification d'intégrité
    print("\n✅ Test 4 : Vérification d'intégrité")
    sha256_hash = hashes.get('sha256')
    if sha256_hash:
        is_valid = verify_file_hash(test_file, sha256_hash)
        print(f"   Hash correct : {is_valid}")
        
        # Test avec un mauvais hash
        is_valid_fake = verify_file_hash(test_file, "hash_incorrect")
        print(f"   Hash incorrect : {is_valid_fake}")
    
    # Test 5 : Informations du fichier
    print("\n📊 Test 5 : Informations fichier")
    file_info = get_file_info(test_file)
    print(f"   Nom : {file_info['name']}")
    print(f"   Taille : {file_info.get('size', 'N/A')} octets")
    print(f"   Existe : {file_info['exists']}")
    
    # Nettoyage : suppression du fichier de test
    if os.path.exists(test_file):
        os.remove(test_file)
        print(f"\n🗑️  Fichier de test supprimé : {test_file}")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS AVEC SUCCÈS !")
    print("="*60 + "\n")

# POINT D'ENTREE

if __name__ == "__main__":
    test_hash_utils()



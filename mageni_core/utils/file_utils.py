# Module d'opérations sécurisées sur les fichiers pour Mageni Antivirus

# OS :Module standart port les operation systeme
import os
# SHUTIL :Module pour les operation de haut niveau sur les fichiers
import shutil
# STAT :Module pour interpreter les permissions de fichiers
import stat
# datetime :Module pour horodater les operation
from datetime import datetime
# typing :Module pour les annotations de type
from typing import List, Optional, Generator, Set
# Importation de nos modules mageni
from mageni_core.utils.logger import get_logger
# Recuperation du logger
logger = get_logger()

# CONSTANTES DE SÉCURITÉ
# Liste des dossier systeme windows a ne jamais modifier

PROTECTED_DIRECTORIES = [
    r"C:\Windows",
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
    r"C:\Users\All Users",
    r"C:\$Recycle.Bin",
    r"C:\System Volume Information",
    r"C:\Boot",
    r"C:\Recovery"
]

# Extensions de fichiers a risque (peuvent executer du code)
DANGEROUS_EXTENSIONS = {
    '.exe', '.dll', '.sys', '.bat', '.cmd', '.ps1', '.vbs', 
    '.js', '.jar', '.msi', '.scr', '.com', '.pif', '.hta',
    '.cpl', '.msc', '.wsf', '.wsh', '.reg'
}

# Extensions de documents (peuvent contenir des macros)
DOCUMENT_EXTENSIONS = {
    '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.pdf', '.rtf', '.csv', '.xml'
}

# Taille maximale pour l'analyse complet d'un fichier(100 mo)
# Au-dela, on fait une analyse partielle pour des raisons de performance
MAX_FULL_SCAN_SIZE = 100 * 1024 * 1024 # 100 Mo en octets

# FONCTIONS DE BASE SÉCURISÉES

def is_safe_path(filepath: str) -> bool: #(bool : retour boolean)
    # Etape 1 : Convertir en chemin absolu (pour eviter les attaque par lien symbolique)
    try:
        absolute_path = os.path.abspath(filepath)
    except Exception:
        logger.error(f"❌ Impossible de résoudre le chemin : {filepath}")
        return False

    # Etape 2 : Normaliser le chemin (supprimer les '..', les '.', les doubles slashes, etc.)
    normalized_path = os.path.normpath(absolute_path)

    # Etape 3 : verifier si le chemin est dans un dossier protege
    for protected_dir in PROTECTED_DIRECTORIES:
        # Normalise aussi le dossier proteger pour la comparaison
        protected_normalized = os.path.normpath(protected_dir)

        # Verifie si le chemin commence par un dossier proteger
        #lower() pour comparaison insensible a la casse( Windows )
        if normalized_path.lower().startswith(protected_normalized.lower()):
            logger.warning(f"🛡️ Chemin protégé détecté : {filepath}")
            logger.warning(f"   Dans le dossier système : {protected_dir}")
            return False

    # Etape 4 : verifier que le chemin existe (optionnel mais recommander)
    # Pour certaines operations, le fichier n'existe pas encore donc on ne le bloque pas
    logger.debug(f"✅ Chemin sûr : {normalized_path}")
    return True

# Recuperer les permissions d'un fichier
def get_file_permissions(filepath: str) -> dict:

    permissions = {
        'readable': False,
        'writable': False,
        'executable': False,
        'is_hidden': False,
        'is_system': False,
        'exists': False
    }

    try:
        #verifier l'existance
        if not os.path.exists(filepath):
            return permissions
        
        permissions['exists'] = True

        # Recupere les statistiques du fichier
        file_stat = os.stat(filepath)

        # Verifie les permissions Unix-like
        # os.R_OK :Readable ?
        permissions['readable'] = os.access(filepath, os.R_OK)

        # os.W_OK : writable ?
        permissions['writable'] = os.access(filepath, os.X_OK)

        # os.W_OK : executable ?
        permissions['executable'] = os.access(filepath, os.X_OK)

        # Verifie si le fichier est cacher (les fichier cacher sur window ont l'attribut FILE_HIDDEN)
        if os.name == 'nt': # 'nt' = windows
            import ctypes
            # Recupere les attributs window du fichier
            attrs = ctypes.windll.kernel32.GetFileAttributesW(filepath)

            # Verifie le bit "cache" (FILE_ATTRIBUTE_HIDDEN = 2)
            permissions['is_hidden'] = bool(attrs & 2)

            # Verifie le bit "systeme" (FILE_ATTRIBUTE_SYSTEME = 4)
            permissions['is_system'] = bool(attrs & 4)

        return permissions

    except Exception as e:
        logger.error(f"❌ Erreur lors de la récupération des permissions : {e}")
        return permissions

def safe_delete(filepath: str) -> bool: # Supprimer un fichier de maniere securiser

    # Enregistrer les differente tentatives
    logger.error(f"🗑️ Tentative de suppression : {filepath}")

    # Etape 1 : Verifier si le chemin du fichier est sur
    if not is_safe_path(filepath):
        logger.error(f"❌ Suppression bloquée pour raison de sécurité : {filepath}")
    return False

    # Etape 2 : verifier si le fichier existe
    if not os.path.exists(filepath):
        logger.warning(f"⚠️ Fichier inexistant : {filepath}")
        return False

    try:
        # Etape 3 : verifier s'il s'agit d'un fichier ou d'un dossier et supprimer en fonction de la nature verifier
        if os.path.isfile(filepath):
            # Supprimer le fichier
            os.remove(filepath)
            logger.info(f"🗑️ Fichier supprimé : {filepath}")

        elif os.path.isdir(filepath):
            # Supprime le dossier et son contenu
            shutil.rmtree(filepath)
            logger.info(f"🗑️ Dossier supprimé : {filepath}")

        return True
        
    except PermissionError:
        logger.error(f"🔒 Permission refusée pour supprimer : {filepath}")
        return False

    except Exception as e:
        logger.error(f"❌ Erreur lors de la suppression de {filepath} : {e}")
        return False

# FONCTION D'ENUMERATION DE FICHIERS
def scan_directory(directory: str, recursive: bool = True, include_hidden: bool = False) -> Generator[str, None, None]: # Parcourir des dossier et trouver des fichiers de maniere sur (un par un pour ne pas saturer la memoire pour des dossiers enormes)

        logger.debug(f"🔍 Scan du dossier : {directory}")

        # Verifier que le dossier existe
        if not os.path.exists(directory):
            logger.error(f"❌ Dossier introuvable : {directory}")
            return

        # Verifier que c'est bien un dossier
        if not os.path.isdir(directory):
            logger.error(f"❌ Ce n'est pas un dossier : {directory}")
            return

        try:
            if recursive: # Parcourir recursivement tous les fichiers et dossiers
                for root, dirs, files in os.walk(directory): # Parcourir recursivement les sous dossiers

                    # Filtrer les dossiers cacher si demander
                    if not include_hidden:
                        # Garde uniquement les dossiers non cacher
                        dirs[:] = [d for d in dirs if not d.startswith('.')]

                    # Parcourir les fichiers dans ce dossier
                    for filename in files:
                        # Filtrer les fichiers cacher si demander
                        if not include_hidden and filename.startswith('.'):
                            continue

                        # Construit le chemin complet
                        filepath = os.path.join(root, filename)

                        # Retourne le fichier (generateur)
                        yield filepath
            else:
                # os.listdir liste seulement le dossier courant (pas recursive)
                for filename in os.listdir(directory):
                    filepath = os.path.join(directory, filename)

                    # Verifier si c'est un fichier (ignorer les sous dossiers)
                    if os.path.isfile(filepath):
                        # Filtrer les fichiers cacher
                        if not include_hidden and filename.startswith('.'):
                            continue

                        yield filepath
        except PermissionError:
            logger.error(f"🔒 Permission refusée pour scanner : {directory}")
            return
        except Exception as e:
            logger.error(f"❌ Erreur lors du scan de {directory} : {e}")
            return

def get_file_type(filepath: str) -> str: # Determiner le type du fichier via son extension
    # Recuperer l'extension en minuscules
    extension = os.path.splitext(filepath)[1].lower()

    # Determine la categorie
    if extension in DANGEROUS_EXTENSIONS:
        return 'executable'
    elif extension in DOCUMENT_EXTENSIONS:
        return 'document'
    elif extension in {'.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'}:
        return 'archive'
    elif extension in {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.mp3', '.mp4', '.avi', '.mkv'}:
        return 'media'
    elif extension in {'.py', '.rb', '.pl', '.sh', '.bash'}:
        return 'script'
    else:
        return 'unknown'

def is_dangerous_file(filepath: str) -> bool: # Verifier si un fichier est potientiellement dangereux

    # Verifier le type du fichier
    file_type = get_file_type(filepath)

    # Considerer les executable comme dangereux
    if file_type in ['executable', 'script']:
        return True

    # Verifier les permission pour les autres types de fichier
    permissions = get_file_permissions(filepath)

    # Considerer les fichier cacher avec permissions d'execution comme suspect
    if permissions.get('is_hidden') and permissions.get('executable'):
        return True

    return False

# FONCTION DE COPIE SECURISER

def safe_copy(source: str, destination: str, overwrite: bool = False) -> bool: # Copier un fichier de maniere securiser

    logger.debug(f"📋 Copie : {source} -> {destination}")

    # Verifier la source
    if not os.path.exists(source):
        logger.error(f"❌ Fichier source introuvable : {source}")
        return False

    # Verifier la destination
    if not overwrite and os.path.exists(destination):
        logger.error(f"❌ Fichier destination existe déjà : {destination}")
        return False

    try:
        # Cree le dossier de destination si necessaire
        dest_dir = os.path.dirname(destination)
        if dest_dir and not os.path.exists(dest_dir):
            os.makedirs(dest_dir, exist_ok=True)

        # Copie le fichier avec metadonnees
        shutil.copy2(source, destination)
        logger.info(f"✅ Copie réussie : {os.path.basename(source)}")
        return True

    except Exception as e:
        logger.error(f"❌ Erreur lors de la copie : {e}")
        return False

# FONCTION TEST

def test_file_utils(): # Fonction de test pour verifier le bonfonctionnement du module

    print("\n" + "="*60)
    print("🧪 TEST DU MODULE DE GESTION DE FICHIERS")
    print("="*60 + "\n")

    # Test 1 : Création d'un fichier de test
    print("📝 Test 1 : Création d'un fichier de test")
    test_file = "test_mageni.txt"

    with open(test_file, 'w', encoding='utf-8') as f:
        f.write("Fichier de test pour Mageni Antivirus\n")
        f.write("Ligne 2\n")
        f.write("Ligne 3\n")

    print(f"   ✅ Fichier créé : {test_file}\n")
    
    # Test 2 : Vérification de sécurité
    print("🛡️ Test 2 : Vérification de sécurité")
    safe = is_safe_path(test_file)
    print(f"   {test_file} est sûr : {safe}")

    # Test d'un dossier système
    system_safe = is_safe_path(r"C:\Windows\System32\notepad.exe")
    print(f"   C:\\Windows\\System32\\notepad.exe est sûr : {system_safe}\n")

    # Test 3 : Permissions
    print("🔐 Test 3 : Permissions du fichier")
    perms = get_file_permissions(test_file)
    for perm, value in perms.items():
        print(f"   {perm:15} : {value}")
    print()

    # Test 4 : Type de fichier
    print("📄 Test 4 : Type de fichier")
    file_type = get_file_type(test_file)
    print(f"   Type : {file_type}")

    # Test avec différents types
    test_files = ['test.exe', 'test.dll', 'test.doc', 'test.pdf', 'test.mp3']
    for test_name in test_files:
        ftype = get_file_type(test_name)
        print(f"   {test_name:15} -> {ftype}")
    print()

    # Test 5 : Dangerosité
    print("⚠️ Test 5 : Détection de fichiers dangereux")
    for test_name in test_files:
        dangerous = is_dangerous_file(test_name)
        print(f"   {test_name:15} -> {'DANGEREUX' if dangerous else 'SÛR'}")
    print()

    # Test 6 : Scan de dossier
    print("🔍 Test 6 : Scan du dossier courant")
    file_count = 0
    for filepath in scan_directory(".", recursive=False):
        file_count += 1
        if file_count <= 5:  # Affiche seulement les 5 premiers
            print(f"   📄 {filepath}")
    print(f"   Total fichiers trouvés : {file_count}\n")

    # Test 7 : Suppression sécurisée
    print("🗑️ Test 7 : Suppression du fichier de test")
    if safe_delete(test_file):
        print(f"   ✅ Fichier supprimé avec succès\n")
    
    print("="*60)
    print("✅ TESTS TERMINÉS AVEC SUCCÈS !")
    print("="*60 + "\n")

    # Point d'entree

if __name__ == "__main__":
    test_file_utils()
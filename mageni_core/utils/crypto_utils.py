"""
Module de chiffrement AES-256-GCM pour Mageni Antivirus.

Fournit :
- Génération et stockage sécurisé d'une clé maître
- Chiffrement authentifié (confidentialité + intégrité)
- Déchiffrement avec vérification du tag
- Rétrocompatibilité XOR (pour les anciens fichiers en quarantaine)

Format d'un fichier chiffré :
    [MAGIC (4)] [VERSION (1)] [NONCE (12)] [TAG (16)] [CIPHERTEXT]

Notions utilisées :
- AES-256-GCM : chiffrement symétrique authentifié
- Nonce : nombre aléatoire unique par chiffrement
- Tag : preuve d'intégrité (détecte toute altération)
- os.urandom : générateur aléatoire cryptographiquement sûr
"""

import os
import struct
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Signature des fichiers chiffrés par Mageni (permet de détecter le format)
MAGIC = b"MAGQ"

# Version du format (1 = AES-GCM, 0 = legacy XOR)
VERSION_AES = 1
VERSION_XOR = 0

# Tailles
NONCE_SIZE = 12   # 96 bits (recommandé pour GCM)
TAG_SIZE = 16     # 128 bits
KEY_SIZE = 32     # 256 bits (AES-256)

# Nom du fichier de clé maître
MASTER_KEY_FILE = ".master.key"


# ============================================================================
# GESTION DE LA CLÉ MAÎTRE
# ============================================================================

def _get_key_path(data_dir: str) -> str:
    """Retourne le chemin du fichier de clé maître."""
    return os.path.join(data_dir, MASTER_KEY_FILE)


# ============================================================================
# GESTION DE LA CLÉ MAÎTRE (DPAPI + permissions)
# ============================================================================

# Marqueur pour distinguer une clé DPAPI d'une clé en clair
DPAPI_MAGIC = b"DPAPI1"


# Flag DPAPI : LOCAL_MACHINE = chiffrement lié à la machine (pas au compte)
CRYPTPROTECT_UI_FORBIDDEN = 0x01
CRYPTPROTECT_LOCAL_MACHINE = 0x04


def _protect_with_dpapi(data: bytes) -> Optional[bytes]:
    """
    Chiffre des données avec Windows DPAPI (machine locale).
    
    Utilise CRYPTPROTECT_LOCAL_MACHINE pour que le service (SYSTEM)
    et la GUI (utilisateur) puissent partager la même clé maître.
    
    Returns:
        Blob chiffré ou None si DPAPI indisponible
    """
    try:
        import win32crypt
        flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
        encrypted = win32crypt.CryptProtectData(
            data,
            "MageniMasterKey",
            None,
            None,
            None,
            flags
        )
        return encrypted
    except ImportError:
        logger.debug("⚠️ win32crypt non disponible (pywin32 manquant)")
        return None
    except Exception as e:
        logger.warning(f"⚠️ DPAPI chiffrement échoué : {e}")
        return None


def _unprotect_with_dpapi(blob: bytes) -> Optional[bytes]:
    """
    Déchiffre des données avec Windows DPAPI (machine locale).
    
    Returns:
        Données en clair ou None si échec
    """
    try:
        import win32crypt
        flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
        _, decrypted = win32crypt.CryptUnprotectData(
            blob,
            None,
            None,
            None,
            flags
        )
        return decrypted
    except ImportError:
        return None
    except Exception as e:
        logger.warning(f"⚠️ DPAPI déchiffrement échoué : {e}")
        return None


def _restrict_permissions(path: str) -> None:
    """
    Restreint les permissions d'un fichier :
    - Windows : icacls (SYSTEM + Administrateurs + utilisateur courant)
    - Unix : chmod 0o600
    """
    try:
        if os.name == "nt":
            import subprocess
            username = os.environ.get("USERNAME", "")
            # Construit la liste des SID autorisés
            # SYSTEM = S-1-5-18, Administrateurs = S-1-5-32-544
            # Utilisateur courant = *SID via %USERNAME%
            cmd = [
                "icacls", path,
                "/inheritance:r",           # Supprime l'héritage
                "/grant:r", "SYSTEM:F",     # SYSTEM : Full
                "/grant:r", "Administrators:F",  # Admins : Full
            ]
            if username:
                cmd.extend(["/grant:r", f"{username}:F"])
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode != 0:
                logger.debug(f"icacls warning : {result.stderr.strip()}")
            else:
                logger.debug(f"🔒 Permissions restreintes : {path}")
        else:
            os.chmod(path, 0o600)
    except Exception as e:
        logger.debug(f"Permissions non restreintes sur {path} : {e}")


def load_or_create_master_key(data_dir: str) -> bytes:
    """
    Charge la clé maître depuis le disque, ou la crée si elle n'existe pas.
    
    Format du fichier :
    - Si commence par DPAPI1 → chiffré avec DPAPI
    - Sinon → clé en clair (legacy, migrée automatiquement)
    
    Args:
        data_dir: Dossier où stocker la clé (ex: data/)
    
    Returns:
        Clé de 32 bytes (AES-256)
    """
    key_path = _get_key_path(data_dir)
    
    if os.path.exists(key_path):
        try:
            with open(key_path, "rb") as f:
                raw = f.read()
            
            # Cas 1 : clé chiffrée DPAPI
            if raw.startswith(DPAPI_MAGIC):
                blob = raw[len(DPAPI_MAGIC):]
                key = _unprotect_with_dpapi(blob)
                if key is not None and len(key) == KEY_SIZE:
                    logger.debug("🔓 Clé maître déchiffrée via DPAPI")
                    return key
                logger.warning("⚠️ Déchiffrement DPAPI échoué, régénération")
            
            # Cas 2 : clé en clair (legacy)
            elif len(raw) == KEY_SIZE:
                logger.info("🔓 Clé maître en clair détectée, migration vers DPAPI...")
                key = raw
                # Tente de migrer vers DPAPI
                encrypted = _protect_with_dpapi(key)
                if encrypted is not None:
                    try:
                        with open(key_path, "wb") as f:
                            f.write(DPAPI_MAGIC + encrypted)
                        _restrict_permissions(key_path)
                        logger.info("✅ Clé maître migrée vers DPAPI")
                    except IOError as e:
                        logger.warning(f"⚠️ Migration DPAPI échouée : {e}")
                else:
                    # DPAPI indisponible : garde en clair mais restreint les permissions
                    _restrict_permissions(key_path)
                    logger.info("ℹ️ Clé maître conservée en clair (DPAPI indisponible)")
                return key
            
            else:
                logger.warning(f"⚠️ Clé maître corrompue (taille {len(raw)}), régénération")
        
        except IOError as e:
            logger.error(f"❌ Impossible de lire la clé maître : {e}")
    
    # Génère une nouvelle clé
    logger.info("🔑 Génération d'une nouvelle clé maître AES-256")
    key = os.urandom(KEY_SIZE)
    
    try:
        os.makedirs(os.path.dirname(key_path) or ".", exist_ok=True)
        
        # Tente de chiffrer avec DPAPI
        encrypted = _protect_with_dpapi(key)
        if encrypted is not None:
            with open(key_path, "wb") as f:
                f.write(DPAPI_MAGIC + encrypted)
            logger.info("✅ Clé maître chiffrée avec DPAPI")
        else:
            # Fallback : clé en clair
            with open(key_path, "wb") as f:
                f.write(key)
            logger.info("ℹ️ Clé maître stockée en clair (DPAPI indisponible)")
        
        _restrict_permissions(key_path)
    
    except IOError as e:
        logger.error(f"❌ Impossible d'écrire la clé maître : {e}")
    
    return key

# ============================================================================
# CHIFFREMENT AES-GCM
# ============================================================================

def encrypt_aes_gcm(plaintext: bytes, key: bytes) -> bytes:
    """
    Chiffre des données avec AES-256-GCM.

    Args:
        plaintext: Données à chiffrer
        key: Clé de 32 bytes

    Returns:
        Blob formaté : MAGIC + VERSION + NONCE + TAG + CIPHERTEXT
    """
    if len(key) != KEY_SIZE:
        raise ValueError(f"Clé invalide : {len(key)} bytes (attendu {KEY_SIZE})")

    # Génère un nonce unique (CRUCIAL : jamais réutiliser)
    nonce = os.urandom(NONCE_SIZE)

    # Chiffre (AESGCM gère le tag automatiquement)
    aesgcm = AESGCM(key)
    # encrypt() retourne ciphertext + tag concaténés
    ct_and_tag = aesgcm.encrypt(nonce, plaintext, None)

    # Sépare ciphertext et tag
    ciphertext = ct_and_tag[:-TAG_SIZE]
    tag = ct_and_tag[-TAG_SIZE:]

    # Format final
    return MAGIC + struct.pack("B", VERSION_AES) + nonce + tag + ciphertext


def decrypt_aes_gcm(blob: bytes, key: bytes) -> bytes:
    """
    Déchiffre un blob AES-GCM et vérifie l'intégrité.

    Args:
        blob: Données chiffrées au format Mageni
        key: Clé de 32 bytes

    Returns:
        Données en clair

    Raises:
        ValueError: Format invalide
        InvalidTag: Intégrité compromise (fichier altéré)
    """
    header_size = len(MAGIC) + 1
    if len(blob) < header_size + NONCE_SIZE + TAG_SIZE:
        raise ValueError("Blob trop court")

    # Vérifie la signature
    if blob[:len(MAGIC)] != MAGIC:
        raise ValueError("Signature MAGQ invalide")

    version = blob[len(MAGIC)]
    if version != VERSION_AES:
        raise ValueError(f"Version non supportée : {version}")

    # Extrait les composants
    offset = header_size
    nonce = blob[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE
    tag = blob[offset:offset + TAG_SIZE]
    offset += TAG_SIZE
    ciphertext = blob[offset:]

    # Déchiffre (lève InvalidTag si altéré)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, None)


# ============================================================================
# RÉTROCOMPATIBILITÉ XOR (pour les anciens fichiers)
# ============================================================================

# Ancienne clé XOR (doit correspondre à quarantine.py)
LEGACY_XOR_KEY = b"MAGENI_ANTIVIRUS_2025_SECURE_KEY_V1"


def legacy_xor(data: bytes) -> bytes:
    """Déchiffre/chiffre avec l'ancien XOR (rétrocompatibilité uniquement)."""
    key_len = len(LEGACY_XOR_KEY)
    keystream = (LEGACY_XOR_KEY * ((len(data) // key_len) + 1))[:len(data)]
    return bytes(a ^ b for a, b in zip(data, keystream))


# ============================================================================
# API HAUT NIVEAU (utilisée par quarantine.py)
# ============================================================================

def encrypt_file_content(plaintext: bytes, data_dir: str) -> bytes:
    """
    Chiffre le contenu d'un fichier avec la clé maître.

    Args:
        plaintext: Contenu en clair
        data_dir: Dossier contenant la clé maître

    Returns:
        Blob chiffré au format Mageni
    """
    key = load_or_create_master_key(data_dir)
    return encrypt_aes_gcm(plaintext, key)


def decrypt_file_content(blob: bytes, data_dir: str) -> bytes:
    """
    Déchiffre un blob Mageni (AES-GCM ou legacy XOR).

    Détecte automatiquement le format :
    - Si commence par MAGQ → AES-GCM
    - Sinon → Legacy XOR

    Args:
        blob: Contenu chiffré
        data_dir: Dossier contenant la clé maître

    Returns:
        Contenu en clair
    """
    if blob.startswith(MAGIC):
        # Nouveau format AES-GCM
        key = load_or_create_master_key(data_dir)
        return decrypt_aes_gcm(blob, key)
    else:
        # Ancien format XOR
        logger.debug("🔓 Déchiffrement legacy XOR détecté")
        return legacy_xor(blob)


# ============================================================================
# TEST
# ============================================================================

def test_crypto():
    """Test du module de chiffrement."""
    import tempfile
    import shutil

    print("\n" + "=" * 60)
    print("🧪 TEST DU MODULE CRYPTO")
    print("=" * 60 + "\n")

    # Dossier temporaire
    temp_dir = tempfile.mkdtemp(prefix="mageni_crypto_")
    print(f"📁 Dossier de test : {temp_dir}\n")

    try:
        # Test 1 : Génération de clé
        print("🧪 Test 1 : Génération de clé maître")
        key1 = load_or_create_master_key(temp_dir)
        key2 = load_or_create_master_key(temp_dir)
        assert key1 == key2, "La clé doit être persistante"
        assert len(key1) == 32, "La clé doit faire 32 bytes"
        print(f"   ✅ Clé persistante de {len(key1)} bytes\n")

        # Test 2 : Chiffrement/déchiffrement basique
        print("🧪 Test 2 : Chiffrement/déchiffrement")
        plaintext = b"Ceci est un fichier malveillant de test."
        blob = encrypt_file_content(plaintext, temp_dir)
        decrypted = decrypt_file_content(blob, temp_dir)
        assert decrypted == plaintext, "Le déchiffrement doit restituer l'original"
        assert blob.startswith(MAGIC), "Le blob doit commencer par MAGQ"
        print(f"   ✅ Chiffré ({len(blob)} bytes) puis déchiffré correctement\n")

        # Test 3 : Détection d'altération
        print("🧪 Test 3 : Détection d'altération")
        tampered = bytearray(blob)
        tampered[-1] ^= 0xFF  # Modifie le dernier byte
        try:
            decrypt_file_content(bytes(tampered), temp_dir)
            print("   ❌ L'altération n'a pas été détectée !")
            assert False
        except InvalidTag:
            print("   ✅ Altération détectée (InvalidTag)\n")

        # Test 4 : Rétrocompatibilité XOR
        print("🧪 Test 4 : Rétrocompatibilité XOR")
        legacy_plaintext = b"Ancien fichier chiffre en XOR"
        legacy_blob = legacy_xor(legacy_plaintext)
        decrypted = decrypt_file_content(legacy_blob, temp_dir)
        assert decrypted == legacy_plaintext
        print("   ✅ Ancien format XOR correctement déchiffré\n")

        # Test 5 : Nonce unique
        print("🧪 Test 5 : Nonce unique par chiffrement")
        blob1 = encrypt_file_content(b"same content", temp_dir)
        blob2 = encrypt_file_content(b"same content", temp_dir)
        # Les nonces sont aux bytes 5-17
        nonce1 = blob1[5:17]
        nonce2 = blob2[5:17]
        assert nonce1 != nonce2, "Les nonces doivent être différents"
        print("   ✅ Nonces différents (pas de réutilisation)\n")

        print("=" * 60)
        print("✅ TOUS LES TESTS PASSENT")
        print("=" * 60 + "\n")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    test_crypto()
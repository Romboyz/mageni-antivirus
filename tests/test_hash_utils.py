"""Tests pour mageni_core/utils/hash_utils.py"""

import os
import pytest
from mageni_core.utils.hash_utils import (
    calculate_file_hash,
    calculate_multiple_hashes,
    calculate_text_hash,
    verify_file_hash,
    get_file_info,
    SUPPORTED_HASH_TYPES,
)


class TestCalculateFileHash:
    """Tests pour calculate_file_hash."""
    
    def test_hash_valid_file(self, sample_text_file):
        """Un fichier valide produit un hash."""
        result = calculate_file_hash(sample_text_file, 'sha256')
        assert result is not None
        assert len(result) == 64  # SHA256 = 64 caractères hex
    
    def test_hash_md5(self, sample_text_file):
        """MD5 produit 32 caractères."""
        result = calculate_file_hash(sample_text_file, 'md5')
        assert result is not None
        assert len(result) == 32
    
    def test_hash_sha1(self, sample_text_file):
        """SHA1 produit 40 caractères."""
        result = calculate_file_hash(sample_text_file, 'sha1')
        assert len(result) == 40
    
    def test_hash_deterministic(self, sample_text_file):
        """Le même fichier produit le même hash."""
        h1 = calculate_file_hash(sample_text_file, 'sha256')
        h2 = calculate_file_hash(sample_text_file, 'sha256')
        assert h1 == h2
    
    def test_hash_different_content(self, temp_dir):
        """Deux contenus différents -> hash différents."""
        f1 = os.path.join(temp_dir, "f1.txt")
        f2 = os.path.join(temp_dir, "f2.txt")
        with open(f1, 'w') as f: f.write("content1")
        with open(f2, 'w') as f: f.write("content2")
        
        h1 = calculate_file_hash(f1, 'sha256')
        h2 = calculate_file_hash(f2, 'sha256')
        assert h1 != h2
    
    def test_hash_nonexistent_file(self):
        """Fichier inexistant -> None."""
        result = calculate_file_hash("/chemin/inexistant.txt")
        assert result is None
    
    def test_hash_directory(self, temp_dir):
        """Dossier au lieu de fichier -> None."""
        result = calculate_file_hash(temp_dir)
        assert result is None
    
    def test_hash_invalid_algorithm(self, sample_text_file):
        """Algorithme invalide -> None."""
        result = calculate_file_hash(sample_text_file, 'invalid_algo')
        assert result is None
    
    def test_hash_empty_file(self, temp_dir):
        """Fichier vide -> hash connu."""
        path = os.path.join(temp_dir, "empty.txt")
        open(path, 'w').close()
        # SHA256 de fichier vide est une constante connue
        expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        result = calculate_file_hash(path, 'sha256')
        assert result == expected


class TestCalculateMultipleHashes:
    """Tests pour calculate_multiple_hashes."""
    
    def test_multiple_hashes(self, sample_text_file):
        """Retourne tous les hash supportés."""
        hashes = calculate_multiple_hashes(sample_text_file)
        assert 'md5' in hashes
        assert 'sha1' in hashes
        assert 'sha256' in hashes
        assert all(v is not None for v in hashes.values())


class TestCalculateTextHash:
    """Tests pour calculate_text_hash."""
    
    def test_text_hash(self):
        """Texte -> hash cohérent."""
        h1 = calculate_text_hash("hello")
        h2 = calculate_text_hash("hello")
        assert h1 == h2
        assert len(h1) == 64
    
    def test_text_hash_different(self):
        """Textes différents -> hash différents."""
        h1 = calculate_text_hash("hello")
        h2 = calculate_text_hash("world")
        assert h1 != h2
    
    def test_text_hash_empty(self):
        """Texte vide -> hash constant."""
        h = calculate_text_hash("")
        assert len(h) == 64


class TestVerifyFileHash:
    """Tests pour verify_file_hash."""
    
    def test_verify_correct(self, sample_text_file):
        """Hash correct -> True."""
        h = calculate_file_hash(sample_text_file, 'sha256')
        assert verify_file_hash(sample_text_file, h) is True
    
    def test_verify_incorrect(self, sample_text_file):
        """Hash incorrect -> False."""
        assert verify_file_hash(sample_text_file, "wrong_hash") is False
    
    def test_verify_case_insensitive(self, sample_text_file):
        """Casse ignorée."""
        h = calculate_file_hash(sample_text_file, 'sha256')
        assert verify_file_hash(sample_text_file, h.upper()) is True


class TestGetFileInfo:
    """Tests pour get_file_info."""
    
    def test_info_existing(self, sample_text_file):
        """Fichier existant -> infos complètes."""
        info = get_file_info(sample_text_file)
        assert info['exists'] is True
        assert info['name'] == "sample.txt"
        assert info['size'] > 0
        assert info['hashes'] is not None
    
    def test_info_missing(self):
        """Fichier manquant -> exists False."""
        info = get_file_info("/chemin/inexistant")
        assert info['exists'] is False
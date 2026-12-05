"""Test complet de la quarantaine AES-256-GCM."""
import sys
import os
import tempfile
import shutil

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.protection.quarantine import QuarantineManager
from mageni_core.utils.crypto_utils import MAGIC, legacy_xor


class FakeThreat:
    """Fausse menace pour les tests."""
    def __init__(self):
        self.malware_name = "Test.Malware"
        self.threat_level = "HIGH"
        self.description = "Menace de test"


def main():
    print("=" * 60)
    print("🧪 TEST QUARANTAINE AES-256-GCM")
    print("=" * 60 + "\n")

    # Dossier temporaire isolé
    temp_dir = tempfile.mkdtemp(prefix="mageni_quar_")
    quarantine_dir = os.path.join(temp_dir, "quarantine")
    print(f"📁 Dossier de test : {temp_dir}\n")

    try:
        qm = QuarantineManager(quarantine_dir=quarantine_dir)

        # ============================================================
        # Test 1 : Mise en quarantaine
        # ============================================================
        print("🧪 Test 1 : Mise en quarantaine")
        original_content = b"Ceci est un malware de test. " * 50
        test_file = os.path.join(temp_dir, "malware.exe")
        with open(test_file, "wb") as f:
            f.write(original_content)

        original_size = os.path.getsize(test_file)
        qid = qm.quarantine_file(test_file, FakeThreat())
        assert qid is not None, "Échec de mise en quarantaine"
        assert not os.path.exists(test_file), "L'original doit être supprimé"
        print(f"   ✅ Quarantaine OK (ID: {qid[:8]}...)\n")

        # ============================================================
        # Test 2 : Le fichier est bien chiffré (pas de plaintext visible)
        # ============================================================
        print("🧪 Test 2 : Vérification du chiffrement")
        item = qm.get_item(qid)
        qpath = item["quarantine_path"]

        with open(qpath, "rb") as f:
            encrypted_blob = f.read()

        # Le blob doit commencer par MAGIC (MAGQ)
        assert encrypted_blob.startswith(MAGIC), \
            f"Le blob ne commence pas par MAGQ (début: {encrypted_blob[:4]})"
        print(f"   ✅ Signature MAGQ présente")

        # Le plaintext ne doit PAS être visible dans le blob
        assert original_content not in encrypted_blob, \
            "Le plaintext est encore visible dans le fichier chiffré !"
        print(f"   ✅ Plaintext absent du fichier chiffré")
        print(f"   📦 Taille originale : {original_size} bytes")
        print(f"   📦 Taille chiffrée  : {len(encrypted_blob)} bytes")
        print(f"      (overhead = {len(encrypted_blob) - original_size} bytes = "
              f"4 MAGIC + 1 VERSION + 12 NONCE + 16 TAG)\n")

        # ============================================================
        # Test 3 : Restauration avec intégrité
        # ============================================================
        print("🧪 Test 3 : Restauration")
        restore_path = os.path.join(temp_dir, "restored.exe")
        ok = qm.restore_file(qid, restore_path)
        assert ok, "Échec de restauration"
        assert os.path.exists(restore_path), "Le fichier restauré doit exister"

        with open(restore_path, "rb") as f:
            restored = f.read()
        assert restored == original_content, \
            "Le contenu restauré ne correspond pas à l'original !"
        print(f"   ✅ Contenu restauré identique ({len(restored)} bytes)\n")

        # ============================================================
        # Test 4 : Détection d'altération du blob
        # ============================================================
        print("🧪 Test 4 : Détection d'altération")
        # On remet un fichier en quarantaine
        test_file2 = os.path.join(temp_dir, "malware2.exe")
        with open(test_file2, "wb") as f:
            f.write(b"another malware" * 20)
        qid2 = qm.quarantine_file(test_file2, FakeThreat())
        item2 = qm.get_item(qid2)
        qpath2 = item2["quarantine_path"]

        # Altère le blob
        with open(qpath2, "rb") as f:
            blob = bytearray(f.read())
        blob[-1] ^= 0xFF  # Modifie le dernier byte
        with open(qpath2, "wb") as f:
            f.write(blob)

        # Tente de restaurer : doit échouer
        restore_path2 = os.path.join(temp_dir, "should_fail.exe")
        ok = qm.restore_file(qid2, restore_path2)
        assert not ok, "La restauration aurait dû échouer (fichier altéré)"
        print(f"   ✅ Altération détectée, restauration refusée\n")

        # ============================================================
        # Test 5 : Rétrocompatibilité XOR
        # ============================================================
        print("🧪 Test 5 : Rétrocompatibilité XOR")
        # Crée manuellement un fichier "legacy" chiffré en XOR
        legacy_plaintext = b"Ancien malware chiffre en XOR"
        legacy_blob = legacy_xor(legacy_plaintext)

        # Simule une entrée d'index legacy
        legacy_qid = "legacy-test-0000-0000-000000000000"
        legacy_path = os.path.join(quarantine_dir, f"{legacy_qid}.quarantine")
        with open(legacy_path, "wb") as f:
            f.write(legacy_blob)

        qm._index["items"][legacy_qid] = {
            "id": legacy_qid,
            "original_path": os.path.join(temp_dir, "legacy.exe"),
            "original_name": "legacy.exe",
            "original_size": len(legacy_plaintext),
            "original_hash": None,
            "quarantine_path": legacy_path,
            "quarantine_date": "2025-01-01T00:00:00",
            "threat_name": "Legacy.Malware",
            "threat_level": "HIGH",
            "threat_description": "Ancien format XOR",
            "restored": False
        }
        qm._save_index()

        # Restaure
        legacy_restore = os.path.join(temp_dir, "legacy_restored.exe")
        ok = qm.restore_file(legacy_qid, legacy_restore)
        assert ok, "Échec restauration legacy"
        with open(legacy_restore, "rb") as f:
            restored_legacy = f.read()
        assert restored_legacy == legacy_plaintext, \
            "Le déchiffrement XOR legacy est cassé !"
        print(f"   ✅ Ancien format XOR correctement restauré\n")

        print("=" * 60)
        print("✅ TOUS LES TESTS PASSENT")
        print("=" * 60 + "\n")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
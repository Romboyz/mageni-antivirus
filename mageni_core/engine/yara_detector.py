"""
Détecteur YARA pour Mageni Antivirus.

Remplace l'ancien HeuristicDetector en chargeant des règles YARA
depuis un dossier local. Aucune connexion internet nécessaire.
"""

import os
from typing import List, Optional

from mageni_core.utils.logger import get_logger
from mageni_core.engine.signature_detector import ThreatInfo

logger = get_logger()

# Import différé
YARA_AVAILABLE = False
try:
    import yara
    YARA_AVAILABLE = True
    logger.info("✅ yara-python importé")
except ImportError as e:
    logger.warning(f"❌ yara-python non disponible : {e}")


# ============================================================================
# DÉTECTEUR YARA
# ============================================================================

class YaraDetector:
    """
    Détecteur basé sur des règles YARA.

    Charge toutes les règles d'un dossier au démarrage, puis les applique
    à chaque fichier analysé.
    """

    def __init__(self, rules_dir: str = None):
        self.rules_dir = rules_dir or self._get_default_rules_dir()
        self.rules = None
        self._is_loaded = False
        self._total_rules = 0

    def _get_default_rules_dir(self) -> str:
        try:
            from config import DATA_DIR
            return os.path.join(DATA_DIR, "rules", "yara")
        except ImportError:
            return "data/rules/yara"

    def is_available(self) -> bool:
        return YARA_AVAILABLE

    def load_rules(self) -> bool:
        """Compile toutes les règles du dossier (une par une pour isoler les erreurs)."""
        if not YARA_AVAILABLE:
            return False

        if not os.path.isdir(self.rules_dir):
            logger.error(f"❌ Dossier de règles YARA introuvable : {self.rules_dir}")
            return False

        # Liste tous les fichiers .yar/.yara
        yar_files = [
            f for f in os.listdir(self.rules_dir)
            if f.endswith((".yar", ".yara"))
        ]

        if not yar_files:
            logger.warning(f"⚠️ Aucun fichier .yar/.yara dans {self.rules_dir}")
            return False

        # Compile chaque fichier individuellement
        rules_dict = {}
        errors = []
        for filename in yar_files:
            path = os.path.join(self.rules_dir, filename)
            namespace = os.path.splitext(filename)[0]
            try:
                rules_dict[namespace] = yara.compile(filepath=path)
            except yara.SyntaxError as e:
                errors.append(f"{filename}: {e}")
            except Exception as e:
                errors.append(f"{filename}: {e}")

        if not rules_dict:
            logger.error("❌ Aucune règle n'a pu être compilée")
            return False

        self.rules = rules_dict
        self._is_loaded = True
        self._total_rules = len(rules_dict)

        logger.info(f"✅ Règles YARA compilées : {self._total_rules}")
        if errors:
            logger.warning(f"⚠️ {len(errors)} fichier(s) ignoré(s) (syntaxe invalide)")
            for err in errors[:5]:
                logger.debug(f"   - {err}")

        return True

    def check_file(self, filepath: str) -> List[ThreatInfo]:
        """Applique les règles YARA à un fichier."""
        if not self._is_loaded or self.rules is None:
            return []

        threats = []
        for namespace, rules in self.rules.items():
            try:
                matches = rules.match(filepath, timeout=10)
            except yara.TimeoutError:
                logger.warning(f"⏱️ Timeout YARA sur {filepath} ({namespace})")
                continue
            except Exception as e:
                logger.debug(f"Erreur YARA sur {filepath} ({namespace}) : {e}")
                continue

            for match in matches:
                meta = match.meta
                severity = meta.get("severity", "MEDIUM")
                description = meta.get("description", "Règle YARA déclenchée")

                threats.append(ThreatInfo(
                    hash_value=f"YARA_{match.rule}",
                    malware_name=f"YARA.{match.rule}",
                    threat_level=severity,
                    description=description,
                    filepath=filepath
                ))

        if threats:
            logger.warning(f"⚠️ YARA : {len(threats)} règle(s) déclenchée(s) sur {filepath}")

        return threats

    def get_statistics(self) -> dict:
        return {
            "available": YARA_AVAILABLE,
            "loaded": self._is_loaded,
            "rules_files": self._total_rules,
            "rules_dir": self.rules_dir,
        }


# ============================================================================
# TEST
# ============================================================================

def test_yara_detector():
    print("\n" + "=" * 60)
    print("🧪 TEST DU DÉTECTEUR YARA")
    print("=" * 60 + "\n")

    detector = YaraDetector()
    print(f"Disponible : {detector.is_available()}")

    if not detector.is_available():
        print("❌ yara-python non installé")
        return

    loaded = detector.load_rules()
    print(f"Règles chargées : {loaded}\n")

    if not loaded:
        return

    stats = detector.get_statistics()
    for k, v in stats.items():
        print(f"   {k:20} : {v}")

    # Test 1 : fichier avec double extension
    print("\n🧪 Test 1 : double extension")
    with open("test_yara.exe", "wb") as f:
        f.write(b"test.pdf.exe content")
    threats = detector.check_file("test_yara.exe")
    for t in threats:
        print(f"   🚨 {t.malware_name} [{t.threat_level}]")
    os.remove("test_yara.exe")

    # Test 2 : fichier avec MZ header
    print("\n🧪 Test 2 : MZ header")
    with open("test_yara_mz.exe", "wb") as f:
        f.write(b"MZ" + os.urandom(100))
    threats = detector.check_file("test_yara_mz.exe")
    for t in threats:
        print(f"   🚨 {t.malware_name} [{t.threat_level}]")
    os.remove("test_yara_mz.exe")

    # Test 3 : fichier sain
    print("\n🧪 Test 3 : fichier sain")
    with open("test_yara_safe.txt", "w") as f:
        f.write("Ceci est un fichier totalement inoffensif.")
    threats = detector.check_file("test_yara_safe.txt")
    if not threats:
        print("   ✅ Aucune menace")
    os.remove("test_yara_safe.txt")

    print("\n" + "=" * 60)
    print("✅ TEST TERMINÉ")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    test_yara_detector()
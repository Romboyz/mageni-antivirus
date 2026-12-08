"""
Détecteur YARA-X pour Mageni Antivirus.

Utilise yara-x (successeur de YARA, écrit en Rust) pour des scans
5 à 10 fois plus rapides. Filtrage par extension et par taille
pour éviter de saturer le CPU.
"""

import os
from typing import List, Optional

from mageni_core.utils.logger import get_logger
from mageni_core.engine.signature_detector import ThreatInfo

logger = get_logger()

# Import différé
YARA_AVAILABLE = False
YARA_X_AVAILABLE = False

# Importe yara-python (toujours, pour le fallback)
try:
    import yara
    YARA_AVAILABLE = True
    logger.info("✅ yara-python importé")
except ImportError as e:
    logger.warning(f"❌ yara-python non disponible : {e}")

# Importe yara-x (optionnel)
try:
    import yara_x
    YARA_X_AVAILABLE = True
    logger.info("✅ yara-x importé")
except ImportError as e:
    logger.warning(f"❌ yara-x non disponible : {e}")

# ============================================================================
# DÉTECTEUR YARA-X
# ============================================================================

class YaraDetector:
    """
    Détecteur basé sur YARA-X (ou yara-python en fallback).
    """

    YARA_ANALYZABLE_EXTENSIONS = {
        '.exe', '.dll', '.sys', '.scr', '.com', '.pif',
        '.ps1', '.bat', '.cmd', '.vbs', '.vbe', '.wsf', '.wsh',
        '.py', '.pyw', '.sh', '.bash',
        '.msi', '.msp', '.msu',
        '.jar', '.so', '.elf', '.hta',
    }

    YARA_MAX_FILE_SIZE = 10 * 1024 * 1024

    def __init__(self, rules_dir: str = None):
        self.rules_dir = rules_dir or self._get_default_rules_dir()
        self.rules = None
        self._is_loaded = False
        self._total_rules = 0
        self._use_yara_x = False

    def _get_default_rules_dir(self) -> str:
        try:
            from config import DATA_DIR
            return os.path.join(DATA_DIR, "rules", "yara")
        except ImportError:
            return "data/rules/yara"

    def is_available(self) -> bool:
        return YARA_AVAILABLE

    def load_rules(self) -> bool:
        if not YARA_AVAILABLE:
            return False

        if not os.path.isdir(self.rules_dir):
            logger.error(f"❌ Dossier de règles YARA introuvable : {self.rules_dir}")
            return False

        yar_files = [
            f for f in os.listdir(self.rules_dir)
            if f.endswith((".yar", ".yara"))
        ]

        if not yar_files:
            logger.warning(f"⚠️ Aucun fichier .yar/.yara dans {self.rules_dir}")
            return False

        if self._use_yara_x:
            return self._load_with_yara_x(yar_files)
        else:
            return self._load_with_yara_python(yar_files)

    # ========================================================================
    # CHARGEMENT
    # ========================================================================

    def _load_with_yara_x(self, yar_files: List[str]) -> bool:
        """Compile toutes les règles dans un seul compilateur YARA-X avec namespaces."""
        try:
            compiler = yara_x.Compiler()
            compiled = 0
            errors = []

            for filename in yar_files:
                path = os.path.join(self.rules_dir, filename)
                namespace = os.path.splitext(filename)[0]
                try:
                    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                        source = f.read()
                    compiler.new_namespace(namespace)
                    compiler.add_source(source)
                    compiled += 1
                except Exception as e:
                    errors.append(f"{filename}: {e}")

            if compiled == 0:
                logger.error("❌ Aucune règle n'a pu être compilée avec yara-x")
                return False

            self.rules = compiler.build()
            self._is_loaded = True
            self._total_rules = compiled

            logger.info(f"✅ Règles YARA-X compilées : {self._total_rules}")
            if errors:
                logger.warning(f"⚠️ {len(errors)} fichier(s) ignoré(s)")

            return True

        except Exception as e:
            logger.error(f"❌ Erreur compilation YARA-X : {e}")
            return False

    def _load_with_yara_python(self, yar_files: List[str]) -> bool:
        """Compile chaque fichier séparément avec yara-python."""
        rules_dict = {}
        errors = []

        for filename in yar_files:
            path = os.path.join(self.rules_dir, filename)
            namespace = os.path.splitext(filename)[0]
            try:
                rules_dict[namespace] = yara.compile(filepath=path)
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
            logger.warning(f"⚠️ {len(errors)} fichier(s) ignoré(s)")

        return True

    # ========================================================================
    # SCAN
    # ========================================================================

    def check_file(self, filepath: str) -> List[ThreatInfo]:
        if not self._is_loaded or self.rules is None:
            return []

        ext = os.path.splitext(filepath)[1].lower()
        if ext not in self.YARA_ANALYZABLE_EXTENSIONS:
            return []

        try:
            if os.path.getsize(filepath) > self.YARA_MAX_FILE_SIZE:
                return []
        except OSError:
            return []

        if self._use_yara_x:
            return self._check_with_yara_x(filepath)
        else:
            return self._check_with_yara_python(filepath)

    def _check_with_yara_x(self, filepath: str) -> List[ThreatInfo]:
        threats = []
        try:
            with open(filepath, 'rb') as f:
                data = f.read()

            results = self.rules.scan(data)

            for match in results.matching_rules:
                meta = {}
                for item in match.metadata:
                    meta[item.identifier] = item.value

                severity = meta.get("severity", "MEDIUM")
                description = meta.get("description", "Règle YARA-X déclenchée")

                threats.append(ThreatInfo(
                    hash_value=f"YARA_{match.identifier}",
                    malware_name=f"YARA.{match.identifier}",
                    threat_level=severity,
                    description=description,
                    filepath=filepath
                ))

        except Exception as e:
            logger.debug(f"Erreur YARA-X sur {filepath} : {e}")

        if threats:
            logger.warning(f"⚠️ YARA-X : {len(threats)} règle(s) déclenchée(s) sur {filepath}")

        return threats

    def _check_with_yara_python(self, filepath: str) -> List[ThreatInfo]:
        threats = []
        for namespace, rules in self.rules.items():
            try:
                matches = rules.match(filepath, timeout=5)
            except yara.TimeoutError:
                continue
            except Exception:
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
            "engine": "yara-x" if self._use_yara_x else "yara-python",
            "loaded": self._is_loaded,
            "rules_files": self._total_rules,
            "rules_dir": self.rules_dir,
        }


# ============================================================================
# TEST
# ============================================================================

def test_yara_detector():
    print("\n" + "=" * 60)
    print("🧪 TEST DU DÉTECTEUR YARA-X")
    print("=" * 60 + "\n")

    detector = YaraDetector()
    print(f"Disponible : {detector.is_available()}")

    if not detector.is_available():
        print("❌ Aucun moteur YARA disponible")
        return

    loaded = detector.load_rules()
    print(f"Règles chargées : {loaded}\n")

    if not loaded:
        return

    stats = detector.get_statistics()
    for k, v in stats.items():
        print(f"   {k:20} : {v}")

    print("\n🧪 Test 1 : .exe avec MZ")
    with open("test_yara_x.exe", "wb") as f:
        f.write(b"MZ" + os.urandom(100))
    threats = detector.check_file("test_yara_x.exe")
    for t in threats:
        print(f"   🚨 {t.malware_name} [{t.threat_level}]")
    os.remove("test_yara_x.exe")

    print("\n🧪 Test 2 : .txt (doit être ignoré)")
    with open("test_yara_x.txt", "w") as f:
        f.write("fichier texte")
    threats = detector.check_file("test_yara_x.txt")
    if not threats:
        print("   ✅ Aucune menace (ignoré)")
    os.remove("test_yara_x.txt")

    print("\n" + "=" * 60)
    print("✅ TEST TERMINÉ")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    test_yara_detector()
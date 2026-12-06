"""
Patch : Intégration de YaraDetector dans Scanner.
"""
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(BASE_DIR, "mageni_core", "engine", "scanner.py")


def main():
    with open(PATH, "r", encoding="utf-8") as f:
        content = f.read()

    if "YaraDetector" in content:
        print("✅ scanner.py : déjà patché")
        return True

    # 1) Ajout de l'import
    old_import = "from mageni_core.engine.heuristic_detector import HeuristicDetector"
    new_import = (
        "from mageni_core.engine.heuristic_detector import HeuristicDetector\n"
        "from mageni_core.engine.yara_detector import YaraDetector"
    )
    if old_import not in content:
        print("❌ Import HeuristicDetector introuvable")
        return False
    content = content.replace(old_import, new_import, 1)

    # 2) Ajout de l'attribut dans __init__
    old_init = "        self.heuristic_detector = HeuristicDetector()"
    new_init = (
        "        self.heuristic_detector = HeuristicDetector()\n"
        "        self.yara_detector = YaraDetector()"
    )
    if old_init not in content:
        print("❌ Bloc __init__ introuvable")
        return False
    content = content.replace(old_init, new_init, 1)

    # 3) Chargement des règles YARA dans initialize()
    old_init2 = "        heur_ok = self.heuristic_detector.load_rules()"
    new_init2 = (
        "        heur_ok = self.heuristic_detector.load_rules()\n"
        "        yara_ok = self.yara_detector.load_rules()"
    )
    if old_init2 not in content:
        print("❌ Bloc initialize() introuvable")
        return False
    content = content.replace(old_init2, new_init2, 1)

    # 4) Log des règles YARA
    old_log = '''        logger.info(f"   Règles heuristiques : {self.heuristic_detector.total_rules}")'''
    new_log = '''        logger.info(f"   Règles heuristiques : {self.heuristic_detector.total_rules}")
        logger.info(f"   Règles YARA : {'✅' if yara_ok else '⏸️ non chargées'}")'''
    if old_log not in content:
        print("❌ Bloc de log introuvable")
        return False
    content = content.replace(old_log, new_log, 1)

    # 5) Appel de YARA dans scan_file()
    old_scan = '''        # 2. Détection heuristique (rapide)
        heur_threats = self.heuristic_detector.check_file(filepath)'''
    new_scan = '''        # 2. Détection heuristique (rapide)
        heur_threats = self.heuristic_detector.check_file(filepath)

        # 2bis. Détection YARA
        yara_threats = self.yara_detector.check_file(filepath)
        heur_threats.extend(yara_threats)'''
    if old_scan not in content:
        print("❌ Bloc scan_file() introuvable")
        return False
    content = content.replace(old_scan, new_scan, 1)

    with open(PATH, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ scanner.py : YaraDetector intégré")
    return True


if __name__ == "__main__":
    print("=" * 60)
    print("🔧 PATCH : Intégration YARA dans Scanner")
    print("=" * 60)
    ok = main()
    print("=" * 60)
    sys.exit(0 if ok else 1)
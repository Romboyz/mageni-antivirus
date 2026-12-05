"""Test de validation du patch IA."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.management.database import Database
from mageni_core.engine.scanner import Scanner

print("=" * 60)
print("🧪 TEST DU PATCH IA")
print("=" * 60 + "\n")

# 1. Vérifie que ai_enabled existe en DB et vaut "0"
db = Database()
value = db.get_setting("ai_enabled", "NOT_FOUND")
print(f"1. DB ai_enabled = '{value}'")
assert value == "0", f"❌ Attendu '0', obtenu '{value}'"
print("   ✅ OK (désactivé par défaut)\n")

# 2. Vérifie que le scanner lit le flag (IA inactive)
scanner = Scanner()
scanner.initialize()
print(f"2. Scanner._ai_enabled = {scanner._ai_enabled}")
assert scanner._ai_enabled is False, "❌ L'IA devrait être désactivée"
print("   ✅ OK (IA inactive)\n")

# 3. Test scan d'un PDF (ne doit PAS être détecté = plus de faux positif)
test_pdf = "test_safe.pdf"
with open(test_pdf, "wb") as f:
    f.write(b"%PDF-1.4\n%fake pdf content for test\n" * 100)

result = scanner.scan_file(test_pdf)
print(f"3. Scan PDF : verdict={result.verdict.value}, score={result.score}")
assert result.verdict.value == "CLEAN", \
    f"❌ Le PDF ne devrait pas être détecté (obtenu {result.verdict.value})"
print("   ✅ OK (pas de faux positif IA)\n")

os.remove(test_pdf)

# 4. Test de non-régression : double extension doit toujours être détectée
print("4. Test non-régression : double extension")
test_exe = "photo.jpg.exe"
with open(test_exe, "wb") as f:
    f.write(b"fake executable content" * 100)

result = scanner.scan_file(test_exe)
print(f"   Scan .jpg.exe : verdict={result.verdict.value}, score={result.score}")
assert result.verdict.value in ("SUSPICIOUS", "INFECTED"), \
    f"❌ Double extension non détectée (obtenu {result.verdict.value})"
print("   ✅ OK (heuristique fonctionne toujours)\n")

os.remove(test_exe)

print("=" * 60)
print("✅ TOUS LES TESTS PASSENT")
print("=" * 60)
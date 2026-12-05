"""Corrige la ligne 541 de settings_view.py."""
import os

path = os.path.join("mageni_gui", "views", "settings_view.py")

with open(path, "r", encoding="utf-8") as f:
    content = f.read()

# Remplace la ligne corrompue par la bonne
bad = 'self.ai_enabled_var.set(self.db.get_setting("ai_enabled", "0") == \\"1\\")'
good = 'self.ai_enabled_var.set(self.db.get_setting("ai_enabled", "0") == "1")'

if bad in content:
    content = content.replace(bad, good)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print("✅ Ligne corrigée")
else:
    # Fallback : cherche n'importe quelle ligne contenant ai_enabled_var.set
    lines = content.split("\n")
    for i, line in enumerate(lines):
        if "ai_enabled_var.set" in line and "\\" in line:
            print(f"⚠️ Ligne {i+1} avant : {repr(line)}")
            lines[i] = '            self.ai_enabled_var.set(self.db.get_setting("ai_enabled", "0") == "1")'
            print(f"✅ Ligne {i+1} corrigée")
            break
    else:
        print("❌ Motif introuvable")
        exit(1)
    
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
"""
Vérifie le contenu des tables threats et alerts.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.management.database import Database

db = Database()

print("\n" + "="*60)
print("📊 CONTENU DES TABLES")
print("="*60 + "\n")

# Compter les entrées
import sqlite3
conn = sqlite3.connect(db.db_path)
conn.row_factory = sqlite3.Row

print("🔍 Table 'threats' :")
cursor = conn.execute("SELECT COUNT(*) as c FROM threats")
print(f"   Total : {cursor.fetchone()['c']}")
cursor = conn.execute("SELECT * FROM threats ORDER BY detected_at DESC LIMIT 5")
for row in cursor.fetchall():
    print(f"   #{row['id']} {row['malware_name']} - {row['filepath'][:60]}")

print("\n🚨 Table 'alerts' :")
cursor = conn.execute("SELECT COUNT(*) as c FROM alerts")
print(f"   Total : {cursor.fetchone()['c']}")
cursor = conn.execute("SELECT * FROM alerts ORDER BY detected_at DESC LIMIT 10")
for row in cursor.fetchall():
    print(f"   #{row['id']} [{row['severity']}] {row['alert_type']} - {row['target'][:50]}")

conn.close()
print("\n" + "="*60 + "\n")
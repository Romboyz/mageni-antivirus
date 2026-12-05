"""
Nettoie les tables threats et alerts (pour les tests).
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sqlite3
from mageni_core.management.database import Database

db = Database()
conn = sqlite3.connect(db.db_path)

print("\n" + "="*60)
print("🧹 NETTOYAGE DES TABLES")
print("="*60 + "\n")

# Compter avant
before_threats = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
before_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
print(f"Avant :")
print(f"  threats : {before_threats}")
print(f"  alerts  : {before_alerts}\n")

# Demande confirmation
resp = input("Vider les 2 tables ? [o/N] : ").strip().lower()
if resp not in ('o', 'oui', 'y', 'yes'):
    print("Annulé")
    conn.close()
    sys.exit(0)

# Vide
conn.execute("DELETE FROM threats")
conn.execute("DELETE FROM alerts")
conn.execute("DELETE FROM scans")
conn.commit()

print("\nAprès :")
print(f"  threats : {conn.execute('SELECT COUNT(*) FROM threats').fetchone()[0]}")
print(f"  alerts  : {conn.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]}")
print(f"  scans   : {conn.execute('SELECT COUNT(*) FROM scans').fetchone()[0]}")

conn.close()
print("\n" + "="*60 + "\n")
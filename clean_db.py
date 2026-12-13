"""
Nettoie les tables alerts, threats et scans pour repartir de zéro.
Ne touche pas à la quarantaine ni aux settings.
"""
import sqlite3
import os
from mageni_core.management.database import Database


def main():
    db = Database()
    conn = sqlite3.connect(db.db_path)

    print("\n" + "=" * 60)
    print("🧹 NETTOYAGE DE LA BASE DE DONNÉES")
    print("=" * 60 + "\n")

    # Compter avant
    before_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    before_threats = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
    before_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

    print(f"Avant :")
    print(f"  Alertes  : {before_alerts}")
    print(f"  Menaces  : {before_threats}")
    print(f"  Scans    : {before_scans}\n")

    # Demander confirmation
    resp = input("Vider les 3 tables ? [o/N] : ").strip().lower()
    if resp not in ('o', 'oui', 'y', 'yes'):
        print("Annulé.")
        conn.close()
        return

    # Vider
    conn.execute("DELETE FROM alerts")
    conn.execute("DELETE FROM threats")
    conn.execute("DELETE FROM scans")
    conn.commit()

    print("\nAprès :")
    print(f"  Alertes  : {conn.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]}")
    print(f"  Menaces  : {conn.execute('SELECT COUNT(*) FROM threats').fetchone()[0]}")
    print(f"  Scans    : {conn.execute('SELECT COUNT(*) FROM scans').fetchone()[0]}")

    conn.close()
    print("\n" + "=" * 60)
    print("✅ BASE DE DONNÉES NETTOYÉE")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
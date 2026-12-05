"""
Test rapide des alertes en base.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.management.database import Database


def main():
    print("\n" + "="*60)
    print("🧪 TEST DES ALERTES EN BASE")
    print("="*60 + "\n")
    
    db = Database()
    
    # Liste les tables
    import sqlite3
    conn = sqlite3.connect(db.db_path)
    tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    )]
    conn.close()
    print(f"📋 Tables : {tables}\n")
    
    if 'alerts' not in tables:
        print("❌ La table 'alerts' n'existe pas !")
        print("   Redémarre Mageni pour créer la table.")
        return
    
    # Test add_alert
    print("🧪 Test 1 : Ajouter une alerte")
    aid = db.add_alert(
        alert_type="TEST",
        severity="HIGH",
        source="behavior",
        target="C:/test.exe",
        pid=1234,
        description="Alerte de test"
    )
    print(f"   ✅ Alerte créée : ID={aid}\n")
    
    # Test get_alerts
    print("🧪 Test 2 : Récupérer les alertes")
    alerts = db.get_alerts(limit=5)
    print(f"   Total : {len(alerts)}")
    for a in alerts:
        print(f"   #{a['id']} [{a['severity']}] {a['alert_type']}")
        print(f"      Cible : {a['target']}")
        print(f"      Source : {a['source']}")
        print(f"      Date : {a['detected_at'][:19]}")
        print()
    
    # Test get_statistics
    print("🧪 Test 3 : Statistiques")
    stats = db.get_statistics()
    print(f"   total_alerts : {stats.get('total_alerts', 0)}")
    print(f"   unacknowledged : {stats.get('unacknowledged_alerts', 0)}\n")
    
    # Test acknowledge
    if alerts:
        print("🧪 Test 4 : Marquer comme vue")
        first_id = alerts[0]['id']
        db.acknowledge_alert(first_id)
        stats = db.get_statistics()
        print(f"   Non vues après : {stats.get('unacknowledged_alerts', 0)}\n")
    
    # Nettoyage (optionnel : retire l'alerte de test)
    print("🧪 Test 5 : Supprimer l'alerte de test")
    if aid:
        db.delete_alert(aid)
        print(f"   ✅ Supprimée\n")
    
    print("="*60)
    print("✅ TEST TERMINÉ")
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
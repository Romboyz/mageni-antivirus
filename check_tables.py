"""
Vérifie les tables de la DB.
"""
import sys
import os
import sqlite3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def check_db(db_path: str, label: str):
    """Affiche les tables d'une DB."""
    print(f"\n{'='*60}")
    print(f"📊 {label}")
    print(f"   Chemin : {db_path}")
    print(f"{'='*60}\n")
    
    if not os.path.exists(db_path):
        print(f"   ❌ Fichier introuvable")
        return
    
    size = os.path.getsize(db_path)
    print(f"   Taille : {size} octets\n")
    
    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        )
        tables = [r[0] for r in cursor.fetchall()]
        conn.close()
        
        print(f"   Tables trouvées ({len(tables)}) :")
        for t in tables:
            print(f"      • {t}")
        
        # Vérifie les tables critiques
        expected = ['alerts', 'quarantine', 'scans', 'settings', 'threats']
        missing = [t for t in expected if t not in tables]
        
        if missing:
            print(f"\n   ⚠️  Tables MANQUANTES : {missing}")
        else:
            print(f"\n   ✅ Toutes les tables essentielles sont là")
        
        # Compte les entrées
        print(f"\n   Contenu :")
        for t in tables:
            if t == 'sqlite_sequence':
                continue
            try:
                conn = sqlite3.connect(db_path)
                c = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()
                conn.close()
                print(f"      {t:20} : {c[0]} entrées")
            except Exception as e:
                print(f"      {t:20} : erreur ({e})")
        
    except Exception as e:
        print(f"   ❌ Erreur : {e}")


def main():
    """Point d'entrée."""
    print("\n" + "="*60)
    print("🔍 VÉRIFICATION DES DBs MAGENI")
    print("="*60)
    
    # DB dev
    check_db("data/mageni.db", "DB DEV")
    
    # DB exe
    check_db("dist/Mageni/data/mageni.db", "DB EXE")


if __name__ == "__main__":
    main()
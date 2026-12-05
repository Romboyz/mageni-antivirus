"""
Test isolé du moniteur comportemental.
"""
import time
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.monitoring.behavior_monitor import BehaviorMonitor


def main():
    print("\n" + "="*60)
    print("🧪 TEST DU MONITEUR COMPORTEMENTAL")
    print("="*60 + "\n")
    
    monitor = BehaviorMonitor()
    
    # Prime les compteurs CPU
    print("📊 Initialisation des compteurs CPU...")
    monitor.prime_cpu_counters()
    
    # Attend 2 secondes pour que psutil calcule les deltas
    print("⏳ Attente de 2 secondes pour les mesures CPU...")
    time.sleep(2)
    
    # Récupère les processus
    print("\n📋 Récupération des processus...")
    procs = monitor.get_current_processes(limit=20)
    
    print(f"\n✅ {len(procs)} processus trouvés\n")
    
    if procs:
        print(f"{'PID':>6} {'NOM':<35} {'CPU':>6} {'RAM (MB)':>10} {'CONN':>5}")
        print("-" * 75)
        for p in procs:
            print(f"{p['pid']:>6} {p['name'][:34]:<35} "
                  f"{p['cpu_percent']:>5.1f}% "
                  f"{p['memory_mb']:>9.1f} "
                  f"{p['connections']:>5}")
    else:
        print("❌ AUCUN PROCESSUS TROUVÉ")
        print("\nDiagnostic :")
        import psutil
        count = 0
        for proc in psutil.process_iter(['pid', 'name']):
            count += 1
            if count <= 5:
                try:
                    print(f"  PID {proc.pid} : {proc.name()}")
                except Exception as e:
                    print(f"  PID {proc.pid} : ERREUR {e}")
        print(f"\n  Total via psutil : {count} processus")


if __name__ == "__main__":
    main()
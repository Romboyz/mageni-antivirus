"""
Test isolé de la détection USB.
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.monitoring.usb_monitor import USBMonitor


def main():
    print("\n" + "="*60)
    print("🧪 TEST DÉTECTION USB")
    print("="*60 + "\n")
    
    # Callbacks
    def on_connect(path):
        print(f"   🟢 CONNEXION : {path}")
    
    def on_disconnect(path):
        print(f"   🔴 DÉCONNEXION : {path}")
    
    # Liste des lecteurs actuels
    print("📀 Détection des lecteurs actuels...")
    monitor = USBMonitor(on_connect=on_connect, on_disconnect=on_disconnect)
    drives = monitor.get_current_drives()
    
    if drives:
        for d in drives:
            print(f"   • {d['mountpoint']} ({d['fstype']}, "
                  f"{d['total']/(1024**3):.2f} Go)")
    else:
        print("   ⚠️  Aucun lecteur USB détecté actuellement")
        print("   ⚠️  Branche ta clé USB maintenant pour voir")
    
    print("\n🚀 Démarrage de la surveillance (60 secondes)")
    print("   Branche/débranche ta clé pour tester\n")
    
    monitor.start()
    
    # Affiche les lecteurs toutes les 5 secondes
    for i in range(12):
        time.sleep(5)
        current = monitor.get_current_drives()
        print(f"   [{i*5+5}s] Lecteurs : {[d['mountpoint'] for d in current]}")
    
    monitor.stop()
    print("\n" + "="*60)
    print("✅ TEST TERMINÉ")
    print("="*60 + "\n")


if __name__ == "__main__":
    main()
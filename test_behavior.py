"""
Test direct du check comportemental.
"""
import psutil
from mageni_core.monitoring.behavior_monitor import BehaviorMonitor

m = BehaviorMonitor()

print("\n=== Test des checks sur les processus 'benign' ===\n")

found = False
for p in psutil.process_iter(['name', 'pid']):
    try:
        name = p.info['name'] or ""
    except Exception:
        continue
    
    if 'benign' not in name.lower():
        continue
    
    found = True
    print(f"--- {name} (PID {p.info['pid']}) ---")
    
    try:
        snap = m._snapshot_process(p)
        if snap is None:
            print("  Snapshot échoué\n")
            continue
        
        print(f"  exe       : {snap.exe!r}")
        print(f"  cmdline   : {snap.cmdline!r}")
        print(f"  cpu%      : {snap.cpu_percent}")
        
        # Teste chaque check
        checks = [
            ("SUSPICIOUS_PATH", m._check_suspicious_path),
            ("NAME_SPOOFING", m._check_name_spoofing),
            ("SUSPICIOUS_LAUNCH", m._check_suspicious_launch_location),
            ("HIGH_CPU", m._check_high_cpu),
            ("MANY_CONNECTIONS", m._check_many_connections),
        ]
        
        for check_name, check_fn in checks:
            try:
                result = check_fn(snap)
                status = "✅ ALERTE" if result else "❌ rien"
                print(f"  {check_name:20} : {status}")
            except Exception as e:
                print(f"  {check_name:20} : ⚠️ erreur: {e}")
        
        print()
    
    except Exception as e:
        print(f"  Erreur: {e}\n")

if not found:
    print("❌ Aucun processus 'benign' trouvé")
    print("Lance d'abord : Start-Process \"$env:USERPROFILE\\Desktop\\benign_app.exe\"")

print("=== Fin ===\n")
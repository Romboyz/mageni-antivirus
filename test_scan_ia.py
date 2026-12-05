"""
Test du scanner complet avec IA sur un fichier.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.engine.scanner import Scanner


def main():
    # Chemin du fichier
    filepath = os.path.join(
        os.environ['USERPROFILE'], 'Desktop', 'innocent.dat'
    )
    
    if not os.path.exists(filepath):
        print(f"❌ Fichier introuvable : {filepath}")
        return
    
    print(f"\n🔍 Test du scanner complet sur : {filepath}\n")
    
    # 1. Crée le scanner
    scanner = Scanner(use_cache=False)  # Désactive le cache pour forcer l'analyse
    scanner.initialize()
    
    print(f"\n🤖 IA chargée : {scanner.ai_detector._is_loaded}")
    print(f"📝 Signatures : {scanner.signature_detector.total_signatures}")
    print(f"📏 Règles : {scanner.heuristic_detector.total_rules}")
    
    # 2. Analyse manuelle étape par étape
    print("\n" + "="*60)
    print("🔬 ANALYSE DÉTAILLÉE")
    print("="*60 + "\n")
    
    # Signatures
    sig = scanner.signature_detector.check_file(filepath)
    print(f"1. Signatures : {'🚨 ' + sig.malware_name if sig else '✅ rien'}")
    
    # Heuristique
    heur = scanner.heuristic_detector.check_file(filepath)
    print(f"2. Heuristique : {len(heur)} détection(s)")
    for h in heur:
        print(f"      • {h.malware_name} [{h.threat_level}]")
    
    # 3. Analyzer pour obtenir le verdict filtré
    result_partiel = scanner.analyzer.analyze(
        filepath, 
        [sig] if sig else [], 
        heur
    )
    print(f"3. Verdict après filtrage signatures + heuristique : "
          f"{result_partiel.verdict.value}")
    
    # 4. IA si le verdict final est CLEAN
    ai = None
    if result_partiel.verdict.value == "CLEAN" and scanner.ai_detector._is_loaded:
        ai = scanner.ai_detector.check_file(filepath)
        print(f"4. IA : {'🚨 ' + ai.malware_name if ai else '✅ rien'}")
    else:
        reason = "verdict non-CLEAN" if result_partiel.verdict.value != "CLEAN" \
                 else "IA non disponible"
        print(f"4. IA : ⏸️  NON APPELÉE ({reason})")
    
    # 3. Scan complet
    print("\n" + "="*60)
    print("📊 SCAN COMPLET")
    print("="*60 + "\n")
    
    result = scanner.scan_file(filepath)
    
    print(f"Verdict : {result.verdict.value}")
    print(f"Score : {result.score}")
    print(f"Menaces : {len(result.threats)}")
    for t in result.threats:
        print(f"   • {t.malware_name} [{t.threat_level}]")
    
    print()


if __name__ == "__main__":
    main()
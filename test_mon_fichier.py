"""
Test direct de l'IA sur un fichier spécifique.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.engine.ai_detector import AIDetector
from mageni_core.engine.feature_extractor import FeatureExtractor


def main():
    # Chemin du fichier à tester
    filepath = os.path.join(
        os.environ['USERPROFILE'], 'Desktop', 'vraiment_suspect.dat'
    )
    
    if not os.path.exists(filepath):
        print(f"❌ Fichier introuvable : {filepath}")
        return
    
    print(f"\n📄 Analyse de : {filepath}\n")
    
    # 1. Extrait les features
    extractor = FeatureExtractor()
    features = extractor.extract(filepath)
    
    if features is None:
        print("❌ Impossible d'extraire les features")
        return
    
    print("📊 Features extraites :")
    labels = [
        "Entropie", "Taille normalisée", "Is PE", "Nb sections",
        "A imports", "Patterns suspects", "Ratio imprimables",
        "Is EXE", "Is script", "Is archive", "Longueur nom", "Nb points nom"
    ]
    for label, val in zip(labels, features):
        print(f"   {label:20} : {val:.3f}")
    
    # 2. Charge l'IA
    print("\n🤖 Chargement du modèle IA...")
    ai = AIDetector()
    print(f"   Disponible : {ai.is_available()}")
    
    if not ai.is_available():
        print("❌ scikit-learn non installé")
        return
    
    loaded = ai.load_model()
    print(f"   Modèle chargé : {loaded}")
    
    if not loaded:
        print("❌ Modèle non trouvé. Lance : python scripts/train_ai.py")
        return
    
    # 3. Prédiction avec détail
    print("\n🔮 Prédiction IA :")
    import numpy as np
    X = np.array([features])
    proba = ai.model.predict_proba(X)[0]
    
    print(f"   Probabilité CLEAN    : {proba[0]:.3f}")
    print(f"   Probabilité MALWARE  : {proba[1]:.3f}")
    print(f"   Seuil de détection   : {ai.model and 0.75}")
    
    # 4. Check_file
    threat = ai.check_file(filepath)
    print()
    if threat:
        print(f"🚨 DÉTECTÉ : {threat.malware_name}")
        print(f"   Sévérité : {threat.threat_level}")
        print(f"   Description : {threat.description}")
    else:
        print(f"✅ Aucune détection IA")
    
    print()


if __name__ == "__main__":
    main()
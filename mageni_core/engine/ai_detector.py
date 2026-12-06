"""
Détecteur IA local basé sur XGBoost entraîné sur EMBER2024.

Utilise l'extracteur de features EMBER (thrember.PEFeatureExtractor)
pour produire les 2 568 features attendues par le modèle.
"""

import os
import pickle
import time
from typing import Optional, List

from mageni_core.utils.logger import get_logger
from mageni_core.engine.signature_detector import ThreatInfo

logger = get_logger()

# Import différé
SKLEARN_AVAILABLE = False
THREMBER_AVAILABLE = False
_IMPORT_ERROR = None

try:
    import numpy as np
    logger.info("✅ numpy importé")
except ImportError as e:
    _IMPORT_ERROR = f"numpy: {e}"
    logger.warning(f"❌ numpy : {e}")

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    logger.info("✅ sklearn importé")
    SKLEARN_AVAILABLE = True
except ImportError as e:
    _IMPORT_ERROR = f"sklearn: {e}"
    logger.warning(f"❌ sklearn : {e}")

try:
    import thrember
    from thrember.features import PEFeatureExtractor
    THREMBER_AVAILABLE = True
    logger.info("✅ thrember importé")
except ImportError as e:
    _IMPORT_ERROR = f"thrember: {e}"
    logger.warning(f"❌ thrember : {e}")


# ============================================================================
# CONSTANTES
# ============================================================================

AI_THRESHOLD = 0.75  # Seuil de confiance pour détecter
N_FEATURES = 2568    # Nombre de features EMBER2024

# Extensions que l'IA doit analyser (uniquement les exécutables)
AI_ANALYZABLE_EXTENSIONS = {
    '.exe', '.dll', '.sys', '.scr', '.com', '.pif',
    '.ps1', '.bat', '.cmd', '.vbs', '.vbe', '.wsf', '.wsh',
    '.py', '.pyw', '.sh', '.bash',
    '.msi', '.msp', '.msu',
    '.jar',
    '.so', '.elf',
    '.hta',
}

# Extensions que l'IA doit IGNORER (faux positifs garantis)
AI_IGNORE_EXTENSIONS = {
    '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz',
    '.vsix', '.whl', '.egg', '.nupkg', '.cab', '.apk',
    '.dmg', '.pkg', '.deb', '.rpm',
    '.mp4', '.mkv', '.avi', '.mp3', '.flac', '.jpg', '.jpeg',
    '.png', '.gif', '.bmp', '.webp', '.ico', '.svg',
    '.iso', '.img', '.vhd', '.vhdx',
    '.html', '.htm', '.css', '.scss', '.sass', '.less',
    '.js', '.jsx', '.ts', '.tsx', '.vue', '.json', '.xml',
    '.map', '.wasm',
    '.txt', '.md', '.log', '.csv', '.pdf', '.doc', '.docx',
    '.xls', '.xlsx', '.ppt', '.pptx',
    '.db', '.sqlite', '.db-wal', '.db-shm', '.db-journal',
    '.pyc', '.pyo', '.pyd',
    '.ttf', '.otf', '.woff', '.woff2', '.eot',
    '.pem', '.crt', '.cer', '.pfx', '.p12',
}


# ============================================================================
# DÉTECTEUR IA
# ============================================================================

class AIDetector:
    """
    Détecteur IA local (EMBER2024 + XGBoost).

    IMPORTANT : Ce détecteur ne doit être appelé QUE si les
    signatures et l'heuristique n'ont RIEN trouvé.
    """

    def __init__(self, model_path: str = None):
        """Initialise le détecteur."""
        self.model_path = model_path or self._get_default_model_path()
        self.model = None
        self.scaler = None
        self.extractor = None
        self._is_loaded = False

        # Stats
        self._predictions = 0
        self._detections = 0
        self._total_time_ms = 0.0

    def _get_default_model_path(self) -> str:
        try:
            from config import DATA_DIR
            return os.path.join(DATA_DIR, "models", "ai_model_ember_10k.pkl")
        except ImportError:
            return "data/models/ai_model_ember_10k.pkl"

    def is_available(self) -> bool:
        """Vérifie si les dépendances sont là."""
        return SKLEARN_AVAILABLE and THREMBER_AVAILABLE

    def load_model(self) -> bool:
        """Charge le modèle, le scaler et l'extracteur EMBER."""
        if not self.is_available():
            logger.warning("⚠️ Dépendances manquantes (sklearn ou thrember)")
            return False

        if not os.path.exists(self.model_path):
            logger.info(f"ℹ️ Aucun modèle IA disponible : {self.model_path}")
            return False

        try:
            # Charge le dictionnaire {model, scaler}
            with open(self.model_path, 'rb') as f:
                data = pickle.load(f)

            self.model = data["model"]
            self.scaler = data["scaler"]

            # Crée l'extracteur EMBER
            self.extractor = PEFeatureExtractor()
            logger.info("🔧 Extracteur EMBER prêt (2568 features)")

            self._is_loaded = True
            logger.info(f"🤖 Modèle IA chargé : {self.model_path}")
            return True

        except Exception as e:
            logger.error(f"❌ Erreur chargement modèle : {e}")
            return False

    def check_file(self, filepath: str) -> Optional[ThreatInfo]:
        """
        Vérifie un fichier via l'IA EMBER.

        IMPORTANT : Ne pas appeler si signatures ou heuristique
        ont déjà détecté quelque chose.
        """
        if not self._is_loaded or self.model is None:
            return None

        # Filtre par extension
        ext = os.path.splitext(filepath)[1].lower()

        if ext in AI_IGNORE_EXTENSIONS:
            logger.debug(f"⏭️ IA ignorée ({ext}) : {filepath}")
            return None

        if ext not in AI_ANALYZABLE_EXTENSIONS:
            logger.debug(f"⏭️ IA ignorée (non-exécutable {ext}) : {filepath}")
            return None

        start = time.time()

        try:
            # Lit le fichier
            with open(filepath, 'rb') as f:
                bytez = f.read()

            if not bytez:
                return None

            # Extrait les 2568 features EMBER
            features = self.extractor.feature_vector(bytez)
            if features is None or len(features) != N_FEATURES:
                logger.debug(f"⚠️ Features invalides pour {filepath}")
                return None

            # Normalise avec le scaler
            X = np.array([features], dtype=np.float32)
            X_scaled = self.scaler.transform(X)

            # Prédiction
            proba = self.model.predict_proba(X_scaled)[0]
            malware_proba = float(proba[1])

            self._predictions += 1
            self._total_time_ms += (time.time() - start) * 1000

            if malware_proba < AI_THRESHOLD:
                return None

            self._detections += 1

            # Sévérité
            if malware_proba > 0.9:
                severity = "HIGH"
            elif malware_proba > 0.8:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            return ThreatInfo(
                hash_value="ai_detected",
                malware_name=f"AI.Suspicious.{int(malware_proba*100)}",
                threat_level=severity,
                description=f"Détecté par IA EMBER (confiance: {malware_proba:.1%})",
                filepath=filepath
            )

        except Exception as e:
            logger.debug(f"Erreur prédiction IA {filepath} : {e}")
            return None

    def get_statistics(self) -> dict:
        """Stats du détecteur."""
        avg_time = (self._total_time_ms / self._predictions
                    if self._predictions > 0 else 0)
        return {
            "available": self.is_available(),
            "loaded": self._is_loaded,
            "predictions": self._predictions,
            "detections": self._detections,
            "avg_time_ms": round(avg_time, 2),
            "threshold": AI_THRESHOLD,
            "features_count": N_FEATURES,
        }


# ============================================================================
# TEST
# ============================================================================

def test_ai_detector():
    """Test du détecteur IA."""
    print("\n" + "="*60)
    print("🧪 TEST DU DÉTECTEUR IA EMBER")
    print("="*60 + "\n")

    detector = AIDetector()
    print(f"Disponible : {detector.is_available()}")

    if detector.is_available():
        loaded = detector.load_model()
        print(f"Modèle chargé : {loaded}\n")
        stats = detector.get_statistics()
        for k, v in stats.items():
            print(f"   {k:20} : {v}")

    print("\n" + "="*60)
    print("✅ TEST TERMINÉ")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_ai_detector()
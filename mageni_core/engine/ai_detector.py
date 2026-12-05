"""
Détecteur IA local basé sur scikit-learn.

Utilise un RandomForest entraîné sur des features statiques.
Optimisé pour ne PAS impacter les performances :
- Chargement unique du modèle
- Prédiction rapide (~1-5ms par fichier)
- Aucune allocation lourde
"""

import os
import pickle
from typing import Optional, List, Tuple

from mageni_core.utils.logger import get_logger
from mageni_core.engine.feature_extractor import FeatureExtractor, NUM_FEATURES
from mageni_core.engine.signature_detector import ThreatInfo

logger = get_logger()

# Import différé
SKLEARN_AVAILABLE = False
_IMPORT_ERROR = None

try:
    import numpy as np
    logger.info("✅ numpy importé")
except ImportError as e:
    _IMPORT_ERROR = f"numpy: {e}"
    logger.warning(f"❌ numpy : {e}")

try:
    from sklearn.ensemble import RandomForestClassifier
    logger.info("✅ sklearn.ensemble importé")
except ImportError as e:
    _IMPORT_ERROR = f"sklearn.ensemble: {e}"
    logger.warning(f"❌ sklearn.ensemble : {e}")

try:
    from sklearn.model_selection import train_test_split
    logger.info("✅ sklearn.model_selection importé")
except ImportError as e:
    _IMPORT_ERROR = f"sklearn.model_selection: {e}"
    logger.warning(f"❌ sklearn.model_selection : {e}")

# Vérifie que tout est OK
try:
    if 'RandomForestClassifier' in dir() and 'np' in dir():
        SKLEARN_AVAILABLE = True
        logger.info("✅ scikit-learn chargé avec succès")
    else:
        logger.warning(f"⚠️ Import incomplet. Dernière erreur : {_IMPORT_ERROR}")
except Exception:
    pass


# ============================================================================
# CONSTANTES
# ============================================================================

AI_THRESHOLD = 0.75  # Seuil de confiance pour détecter
# Extensions que l'IA doit analyser
# (uniquement les fichiers qui peuvent exécuter du code)
AI_ANALYZABLE_EXTENSIONS = {
    # Exécutables Windows
    '.exe', '.dll', '.sys', '.scr', '.com', '.pif',
    # Scripts exécutables
    '.ps1', '.bat', '.cmd', '.vbs', '.vbe', '.wsf', '.wsh',
    # Scripts avec exécution native
    '.py', '.pyw', '.sh', '.bash',
    # Paquets potentiellement dangereux
    '.msi', '.msp', '.msu',
    # Java (peut exécuter du code)
    '.jar',
    # DLL / binaires Linux
    '.so', '.elf',
    # Auto-exécutables (peuvent lancer des exe)
    '.hta',
}

# Extensions que l'IA doit IGNORER (faux positifs garantis)
AI_IGNORE_EXTENSIONS = {
    # Archives (haute entropie normale)
    '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz',
    '.vsix', '.whl', '.egg', '.nupkg', '.cab', '.apk',
    '.dmg', '.pkg', '.deb', '.rpm',
    # Médias (déjà compressés)
    '.mp4', '.mkv', '.avi', '.mp3', '.flac', '.jpg', '.jpeg',
    '.png', '.gif', '.bmp', '.webp', '.ico', '.svg',
    # Images disque
    '.iso', '.img', '.vhd', '.vhdx',
    # Web (pas exécutables côté client)
    '.html', '.htm', '.css', '.scss', '.sass', '.less',
    '.js', '.jsx', '.ts', '.tsx', '.vue', '.json', '.xml',
    '.map', '.wasm',
    # Documents
    '.txt', '.md', '.log', '.csv', '.pdf', '.doc', '.docx',
    '.xls', '.xlsx', '.ppt', '.pptx',
    # Base de données et fichiers de dev
    '.db', '.sqlite', '.db-wal', '.db-shm', '.db-journal',
    '.pyc', '.pyo', '.pyd',
    # Fonts
    '.ttf', '.otf', '.woff', '.woff2', '.eot',
    # Certificats
    '.pem', '.crt', '.cer', '.pfx', '.p12',
}


# ============================================================================
# DÉTECTEUR IA
# ============================================================================

class AIDetector:
    """
    Détecteur IA local.
    
    IMPORTANT : Ce détecteur ne doit être appelé QUE si les
    signatures et l'heuristique n'ont RIEN trouvé. Son rôle est
    de détecter les malwares INCONNUS.
    """
    
    def __init__(self, model_path: str = None):
        """Initialise le détecteur."""
        self.extractor = FeatureExtractor()
        self.model_path = model_path or self._get_default_model_path()
        self.model = None
        self._is_loaded = False
        
        # Stats
        self._predictions = 0
        self._detections = 0
        self._total_time_ms = 0.0
    
    def _get_default_model_path(self) -> str:
        try:
            from config import DATA_DIR
            return os.path.join(DATA_DIR, "models", "ai_model.pkl")
        except ImportError:
            return "data/models/ai_model.pkl"
    
    def is_available(self) -> bool:
        """Vérifie si scikit-learn est là."""
        return SKLEARN_AVAILABLE
    
    def load_model(self) -> bool:
        """Charge le modèle depuis le disque."""
        if not SKLEARN_AVAILABLE:
            return False
        
        if not os.path.exists(self.model_path):
            logger.info(f"ℹ️ Aucun modèle IA disponible")
            return False
        
        try:
            with open(self.model_path, 'rb') as f:
                self.model = pickle.load(f)
            self._is_loaded = True
            logger.info(f"🤖 Modèle IA chargé : {self.model_path}")
            return True
        except Exception as e:
            logger.error(f"❌ Erreur chargement modèle : {e}")
            return False
    
    def save_model(self) -> bool:
        """Sauvegarde le modèle."""
        if self.model is None:
            return False
        try:
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            with open(self.model_path, 'wb') as f:
                pickle.dump(self.model, f)
            logger.info(f"💾 Modèle IA sauvegardé")
            return True
        except Exception as e:
            logger.error(f"❌ Erreur sauvegarde : {e}")
            return False
    
    def train(self, malware_files: List[str], clean_files: List[str]) -> bool:
        """Entraîne le modèle."""
        if not SKLEARN_AVAILABLE:
            logger.error("❌ scikit-learn non disponible")
            return False
        
        logger.info(f"🎓 Entraînement IA : {len(malware_files)} malwares, "
                    f"{len(clean_files)} fichiers sains")
        
        # Extrait les features
        X_mal, _ = self.extractor.extract_batch(malware_files)
        X_clean, _ = self.extractor.extract_batch(clean_files)
        
        if not X_mal or not X_clean:
            logger.error("❌ Pas assez de données")
            return False
        
        X = X_mal + X_clean
        y = [1] * len(X_mal) + [0] * len(X_clean)
        
        logger.info(f"   {len(X)} vecteurs extraits")
        
        # Split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        # RandomForest (rapide, bonne précision)
        self.model = RandomForestClassifier(
            n_estimators=50,   # Réduit pour vitesse
            max_depth=8,
            random_state=42,
            n_jobs=1,          # Un seul thread : ne pas saturer le CPU
        )
        
        self.model.fit(X_train, y_train)
        
        accuracy = self.model.score(X_test, y_test)
        logger.info(f"   Précision : {accuracy:.2%}")
        
        self._is_loaded = True
        self.save_model()
        return True
    
    # Extensions que l'IA ne doit PAS analyser (trop de faux positifs)
    SKIP_AI_EXTENSIONS = {
        # Archives et installateurs (haute entropie normale)
        '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz',
        '.vsix',          # Extensions VSCode
        '.jar',           # Java archives
        '.whl', '.egg',   # Python packages
        '.nupkg',         # NuGet
        '.cab', '.msi', '.msu', '.msp',  # Windows installers
        '.dmg', '.pkg',   # macOS
        '.deb', '.rpm', '.apk',  # Linux/Android
        # Formats compressés courants
        '.iso', '.img', '.vhd', '.vhdx',
        # Médias (déjà compressés)
        '.mp4', '.mkv', '.mp3', '.jpg', '.png', '.gif',
    }

    def check_file(self, filepath: str) -> Optional[ThreatInfo]:
        """
        Vérifie un fichier via l'IA.
        
        IMPORTANT : Ne pas appeler ceci si les signatures ou
        l'heuristique ont déjà détecté quelque chose.
        
        L'IA n'analyse que les extensions exécutables pour éviter
        les faux positifs massifs sur les fichiers de dev/web.
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            ThreatInfo si détecté, None sinon
        """
        if not self._is_loaded or self.model is None:
            return None
        
        # === FILTRE PAR EXTENSION ===
        ext = os.path.splitext(filepath)[1].lower()
        
        # Ignore explicitement certaines extensions
        if ext in AI_IGNORE_EXTENSIONS:
            logger.debug(f"⏭️ IA ignorée ({ext}) : {filepath}")
            return None
        
        # N'analyse QUE les extensions exécutables connues
        if ext not in AI_ANALYZABLE_EXTENSIONS:
            logger.debug(f"⏭️ IA ignorée (non-exécutable {ext}) : {filepath}")
            return None
        
        import time
        start = time.time()
        
        try:
            features = self.extractor.extract(filepath)
            if features is None:
                return None
            
            X = np.array([features])
            proba = self.model.predict_proba(X)[0]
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
                description=f"Détecté par IA (confiance: {malware_proba:.1%})",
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
            "available": SKLEARN_AVAILABLE,
            "loaded": self._is_loaded,
            "predictions": self._predictions,
            "detections": self._detections,
            "avg_time_ms": round(avg_time, 2),
            "threshold": AI_THRESHOLD,
        }


# ============================================================================
# TEST
# ============================================================================

def test_ai_detector():
    """Test du détecteur IA."""
    print("\n" + "="*60)
    print("🧪 TEST DU DÉTECTEUR IA")
    print("="*60 + "\n")
    
    detector = AIDetector()
    print(f"Disponible : {detector.is_available()}")
    
    if detector.is_available():
        loaded = detector.load_model()
        print(f"Modèle chargé : {loaded}\n")
        stats = detector.get_statistics()
        for k, v in stats.items():
            print(f"   {k:15} : {v}")
    
    print("\n" + "="*60)
    print("✅ TEST TERMINÉ")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_ai_detector()
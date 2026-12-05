import os
import sys
import pickle
import time
import numpy as np
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from mageni_core.utils.logger import get_logger

logger = get_logger()

EMBER_DIR = r"D:\datasets\ember"
N_FEATURES = 2568
MAX_SAMPLES = 200_000
OUTPUT_MODEL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "models", "ai_model_ember.pkl")

def main():
    print("=" * 60)
    print("🎓 ENTRAÎNEMENT XGBOOST (memmap, 2568 features)")
    print("=" * 60 + "\n")

    x_path = os.path.join(EMBER_DIR, "X_train.dat")
    y_path = os.path.join(EMBER_DIR, "y_train.dat")

    logger.info("📂 Ouverture des fichiers en memmap...")
    # Ouvre les fichiers sans les charger en RAM
    X_mmap = np.memmap(x_path, dtype=np.float32, mode='r', shape=(3_120_000, N_FEATURES))
    y_mmap = np.memmap(y_path, dtype=np.int32, mode='r', shape=(3_120_000,))

    # Sélectionne 100k sains + 100k malwares
    half = MAX_SAMPLES // 2
    clean_indices = np.where(y_mmap == 0)[0][:half]
    malware_indices = np.where(y_mmap == 1)[0][:half]

    indices = np.concatenate([clean_indices, malware_indices])
    np.random.shuffle(indices)

    logger.info(f"✅ {len(indices)} indices sélectionnés (sains: {len(clean_indices)}, malwares: {len(malware_indices)})")

    # Charge les features correspondantes
    logger.info("⏳ Chargement des features sélectionnées...")
    X = X_mmap[indices].copy()
    y = y_mmap[indices].copy()

    logger.info(f"✅ {len(X)} échantillons chargés")
    logger.info(f"   Sains : {np.sum(y == 0)} | Malwares : {np.sum(y == 1)}")
    logger.info(f"   X min/max : {X.min():.2f} / {X.max():.2f}")

    # Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    logger.info(f"   Train : {len(X_train)} | Test : {len(X_test)}")

    # Normalisation
    logger.info("🔧 Normalisation...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Entraînement
    logger.info("🚀 Entraînement XGBoost...")
    start = time.time()
    model = xgb.XGBClassifier(
        n_estimators=100, max_depth=6, learning_rate=0.1,
        objective="binary:logistic", eval_metric="logloss",
        n_jobs=-1, random_state=42, tree_method="hist"
    )
    model.fit(X_train_scaled, y_train)
    logger.info(f"✅ Entraînement terminé en {time.time() - start:.1f}s")

    # Évaluation
    y_pred = model.predict(X_test_scaled)
    logger.info(f"   Accuracy  : {accuracy_score(y_test, y_pred):.4f}")
    logger.info(f"   Precision : {precision_score(y_test, y_pred, zero_division=0):.4f}")
    logger.info(f"   Recall    : {recall_score(y_test, y_pred, zero_division=0):.4f}")
    logger.info(f"   F1-score  : {f1_score(y_test, y_pred, zero_division=0):.4f}")

    # Sauvegarde
    os.makedirs(os.path.dirname(OUTPUT_MODEL), exist_ok=True)
    with open(OUTPUT_MODEL, "wb") as f:
        pickle.dump({"model": model, "scaler": scaler}, f)
    logger.info(f"💾 Modèle sauvegardé : {OUTPUT_MODEL}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
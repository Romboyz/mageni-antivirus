import os
import time
import numpy as np
import xgboost as xgb

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

# ==========================================
# CONFIGURATION
# ==========================================

DATASET_DIR = r"D:\datasets\ember_small_verified"

X_PATH = os.path.join(DATASET_DIR, "X_train.npy")
Y_PATH = os.path.join(DATASET_DIR, "y_train.npy")

N_FEATURES = 2568
MAX_SAMPLES = 5000

# ==========================================
# CHARGEMENT DES DONNEES
# ==========================================

def main():

    print("========== TEST ENTRAINEMENT EMBER ==========")

    print("\nChargement du dataset...")

    X = np.load(X_PATH, mmap_mode="r")
    y = np.load(Y_PATH, mmap_mode="r")

    assert X.shape == (200000, N_FEATURES)
    assert y.shape == (200000,)

    # Sélection équilibrée
    rng = np.random.default_rng(42)

    healthy = np.flatnonzero(y == 0)
    malware = np.flatnonzero(y == 1)

    selected_healthy = rng.choice(
        healthy, MAX_SAMPLES // 2, replace=False
    )

    selected_malware = rng.choice(
        malware, MAX_SAMPLES // 2, replace=False
    )

    indices = np.concatenate([
        selected_healthy,
        selected_malware
    ])

    rng.shuffle(indices)

    X_small = np.asarray(X[indices])
    y_small = np.asarray(y[indices])

    print(f"\nÉchantillons chargés : {len(y_small)}")
    print("Sains :", np.sum(y_small == 0))
    print("Malwares :", np.sum(y_small == 1))

    # ==========================================
    # SEPARATION TRAIN / TEST
    # ==========================================

    X_train, X_test, y_train, y_test = train_test_split(
        X_small,
        y_small,
        test_size=0.20,
        random_state=42,
        stratify=y_small
    )

    print("\nEntraînement :", len(y_train))
    print("Test :", len(y_test))

    del X_small, y_small, X, y

    # ==========================================
    # MODELE XGBOOST
    # ==========================================

    print("\nConfiguration du modèle...")

    model = xgb.XGBClassifier(
        n_estimators=50,
        max_depth=4,
        learning_rate=0.1,
        objective="binary:logistic",
        eval_metric="logloss",
        tree_method="hist",
        max_bin=64,
        n_jobs=1,
        subsample=0.8,
        colsample_bytree=0.5,
        random_state=42
    )

    # ==========================================
    # ENTRAINEMENT
    # ==========================================

    print("\nDébut de l'entraînement...")

    start = time.time()

    model.fit(X_train, y_train)

    duration = time.time() - start

    print(f"\nEntraînement terminé en {duration:.2f} secondes.")

    # ==========================================
    # EVALUATION
    # ==========================================

    print("\nÉvaluation du modèle...")

    predictions = model.predict(X_test)

    print("\n========== RESULTATS ==========")

    print("Accuracy :", round(
        accuracy_score(y_test, predictions), 4
    ))

    print("Precision :", round(
        precision_score(y_test, predictions, zero_division=0), 4
    ))

    print("Recall :", round(
        recall_score(y_test, predictions, zero_division=0), 4
    ))

    print("F1-score :", round(
        f1_score(y_test, predictions, zero_division=0), 4
    ))

    print("\n========== TEST TERMINE ==========")


if __name__ == "__main__":
    main()
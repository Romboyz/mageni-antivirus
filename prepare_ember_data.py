import os
import numpy as np

EMBER_DIR = r"D:\datasets\ember"
N_FEATURES = 2381
MAX_SAMPLES = 200_000

def main():
    x_path = os.path.join(EMBER_DIR, "X_train.dat")
    y_path = os.path.join(EMBER_DIR, "y_train.dat")

    print("📂 Lecture des labels...")
    y = np.fromfile(y_path, dtype=np.int32, count=MAX_SAMPLES)
    print(f"📊 Total labels lus : {len(y)}")

    print(f"⏳ Lecture des {MAX_SAMPLES} premiers échantillons (float64, séquentiel)...")
    # Lit seulement MAX_SAMPLES * N_FEATURES valeurs (pas tout le fichier)
    X = np.fromfile(
        x_path,
        dtype=np.float64,
        count=MAX_SAMPLES * N_FEATURES
    ).reshape(MAX_SAMPLES, N_FEATURES)

    print(f"✅ X chargé : {X.shape}")
    print(f"✅ y chargé : {y.shape}")
    print(f"   Sains : {np.sum(y == 0)} | Malwares : {np.sum(y == 1)}")
    print(f"   X min/max : {X.min():.2f} / {X.max():.2f}")

    np.save(os.path.join(EMBER_DIR, "X_train_small.npy"), X)
    np.save(os.path.join(EMBER_DIR, "y_train_small.npy"), y)

    print("✅ Fichiers sauvegardés :")
    print(f"   X_train_small.npy : {X.shape}")
    print(f"   y_train_small.npy : {y.shape}")
    return 0

if __name__ == "__main__":
    import sys
    sys.exit(main())
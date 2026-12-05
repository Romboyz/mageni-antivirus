import os
import numpy as np

EMBER_DIR = r"D:\datasets\ember"
N_FEATURES = 2568  # ⚠️ EMBER2024 = 2568 features
MAX_SAMPLES = 200_000

X_src = os.path.join(EMBER_DIR, "X_train.dat")
y_src = os.path.join(EMBER_DIR, "y_train.dat")
X_dst = os.path.join(EMBER_DIR, "X_train_small.dat")
y_dst = os.path.join(EMBER_DIR, "y_train_small.dat")

def main():
    print("📂 Lecture des labels...")
    y = np.fromfile(y_src, dtype=np.int32, count=MAX_SAMPLES)
    print(f"✅ {len(y)} labels lus")

    print(f"⏳ Lecture des {MAX_SAMPLES} premiers échantillons (float32)...")
    X = np.fromfile(X_src, dtype=np.float32, count=MAX_SAMPLES * N_FEATURES)
    print(f"✅ {len(X)} valeurs lues (soit {len(X) // N_FEATURES} échantillons)")

    print("💾 Écriture des petits fichiers .dat...")
    X.tofile(X_dst)
    y.tofile(y_dst)

    print("✅ Fichiers créés :")
    print(f"   {X_dst} ({os.path.getsize(X_dst) / (1024**3):.2f} Go)")
    print(f"   {y_dst} ({os.path.getsize(y_dst) / (1024**2):.2f} Mo)")
    return 0

if __name__ == "__main__":
    import sys
    sys.exit(main())
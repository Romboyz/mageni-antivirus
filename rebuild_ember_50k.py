import os
import numpy as np

SOURCE = r"D:\datasets\ember"
DEST = r"D:\datasets\ember_50k"

N_FEATURES = 2568
N_SAMPLES = 3_120_000
SAMPLES_PER_CLASS = 25_000  # 25k sains + 25k malwares = 50k total

os.makedirs(DEST, exist_ok=True)

X = np.memmap(
    os.path.join(SOURCE, "X_train.dat"),
    dtype=np.float32,
    mode="r",
    shape=(N_SAMPLES, N_FEATURES)
)

y = np.memmap(
    os.path.join(SOURCE, "y_train.dat"),
    dtype=np.int32,
    mode="r"
)

healthy = np.flatnonzero(y == 0)
malware = np.flatnonzero(y == 1)

print("========== RECONSTRUCTION EMBER 50K ==========")
print("Fichiers sains disponibles :", len(healthy))
print("Malwares disponibles :", len(malware))

rng = np.random.default_rng(42)

selected_healthy = rng.choice(healthy, SAMPLES_PER_CLASS, replace=False)
selected_malware = rng.choice(malware, SAMPLES_PER_CLASS, replace=False)

indices = np.concatenate([selected_healthy, selected_malware])
rng.shuffle(indices)

X_out = np.lib.format.open_memmap(
    os.path.join(DEST, "X_train.npy"),
    mode="w+",
    dtype=np.float32,
    shape=(50_000, N_FEATURES)
)

y_out = np.lib.format.open_memmap(
    os.path.join(DEST, "y_train.npy"),
    mode="w+",
    dtype=np.int32,
    shape=(50_000,)
)

print("\nCopie des échantillons...")

for start in range(0, 50_000, 1_000):
    end = min(start + 1_000, 50_000)
    X_out[start:end] = X[indices[start:end]]
    y_out[start:end] = y[indices[start:end]]
    print(f"{end}/50000")

print("✅ Fichiers créés dans", DEST)
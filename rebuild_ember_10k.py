import os
import numpy as np

SOURCE = r"D:\datasets\ember"
DEST = r"D:\datasets\ember_10k"

N_FEATURES = 2568
N_SAMPLES = 3_120_000
SAMPLES_PER_CLASS = 5_000  # 5k sains + 5k malwares = 10k total

os.makedirs(DEST, exist_ok=True)

# Ouvre les fichiers source en memmap (pas de chargement en RAM)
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

print("========== RECONSTRUCTION EMBER 10K ==========")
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
    shape=(10_000, N_FEATURES)
)

y_out = np.lib.format.open_memmap(
    os.path.join(DEST, "y_train.npy"),
    mode="w+",
    dtype=np.int32,
    shape=(10_000,)
)

print("\nCopie des échantillons...")

for start in range(0, 10_000, 1_000):
    end = min(start + 1_000, 10_000)
    batch_indices = indices[start:end]
    X_out[start:end] = X[batch_indices]
    y_out[start:end] = y[batch_indices]
    print(f"{end}/10000")

print("✅ Fichiers créés :")
print(f"   {DEST}\\X_train.npy")
print(f"   {DEST}\\y_train.npy")
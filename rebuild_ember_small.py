import os
import numpy as np

SOURCE = r"D:\datasets\ember"
DEST = r"D:\datasets\ember_small_verified"

N_FEATURES = 2568
N_SAMPLES = 3_120_000
SAMPLES_PER_CLASS = 100_000

os.makedirs(DEST, exist_ok=True)

print("========== RECONSTRUCTION EMBER ==========")

# Lecture mémoire du dataset original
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

# Identification des classes
healthy = np.flatnonzero(y == 0)
malware = np.flatnonzero(y == 1)

print("Fichiers sains :", len(healthy))
print("Malwares :", len(malware))

if len(healthy) < SAMPLES_PER_CLASS:
    raise ValueError("Pas assez de fichiers sains.")

if len(malware) < SAMPLES_PER_CLASS:
    raise ValueError("Pas assez de malwares.")

# Sélection aléatoire équilibrée
rng = np.random.default_rng(42)

selected_healthy = rng.choice(
    healthy,
    SAMPLES_PER_CLASS,
    replace=False
)

selected_malware = rng.choice(
    malware,
    SAMPLES_PER_CLASS,
    replace=False
)

indices = np.concatenate([
    selected_healthy,
    selected_malware
])

rng.shuffle(indices)

# Création des nouveaux fichiers
X_out = np.lib.format.open_memmap(
    os.path.join(DEST, "X_train.npy"),
    mode="w+",
    dtype=np.float32,
    shape=(200_000, N_FEATURES)
)

y_out = np.lib.format.open_memmap(
    os.path.join(DEST, "y_train.npy"),
    mode="w+",
    dtype=np.int32,
    shape=(200_000,)
)

print("\nCopie des échantillons...")

# Copie progressive : 1000 lignes à la fois
for start in range(0, 200_000, 1000):

    end = min(start + 1000, 200_000)

    batch_indices = indices[start:end]

    X_out[start:end] = X[batch_indices]
    y_out[start:end] = y[batch_indices]

    if end % 20_000 == 0:
        print(f"{end}/200000 échantillons copiés")

X_out.flush()
y_out.flush()

print("\n========== TERMINÉ ==========")
print("Shape :", X_out.shape)
print("Sains :", np.sum(y_out == 0))
print("Malwares :", np.sum(y_out == 1))

del X_out, y_out, X, y

print("Dataset sauvegardé dans :", DEST)
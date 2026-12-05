import numpy as np

DATA_DIR = r"D:\datasets\ember_small"

N_SAMPLES = 200_000
N_FEATURES = 2568
CHUNK_SIZE = 10_000

X = np.memmap(
    DATA_DIR + r"\X_train.dat",
    dtype=np.float32,
    mode="r",
    shape=(N_SAMPLES, N_FEATURES)
)

y = np.memmap(
    DATA_DIR + r"\y_train.dat",
    dtype=np.int32,
    mode="r"
)

global_min = np.inf
global_max = -np.inf

min_info = None
max_info = None

feature_min = np.full(N_FEATURES, np.inf)
feature_max = np.full(N_FEATURES, -np.inf)

for start in range(0, N_SAMPLES, CHUNK_SIZE):

    end = min(start + CHUNK_SIZE, N_SAMPLES)

    block = X[start:end]

    local_min = block.min()
    local_max = block.max()

    if local_min < global_min:
        global_min = local_min
        pos = np.unravel_index(
            np.argmin(block), block.shape
        )
        min_info = (start + pos[0], pos[1])

    if local_max > global_max:
        global_max = local_max
        pos = np.unravel_index(
            np.argmax(block), block.shape
        )
        max_info = (start + pos[0], pos[1])

    feature_min = np.minimum(
        feature_min, block.min(axis=0)
    )

    feature_max = np.maximum(
        feature_max, block.max(axis=0)
    )

print("\n========== VALEURS EXTREMES ==========")

print("Minimum global :", global_min)
print("Position :", min_info)

print("Maximum global :", global_max)
print("Position :", max_info)

print("\n========== ECHANTILLONS CONCERNES ==========")

for name, info in [
    ("MINIMUM", min_info),
    ("MAXIMUM", max_info)
]:

    row, col = info

    print(f"\n{name}")
    print("Ligne :", row)
    print("Feature :", col)
    print("Valeur :", X[row, col])
    print("Label :", y[row])

print("\n========== TOP 20 FEATURES ==========")

importance = np.maximum(
    np.abs(feature_min),
    np.abs(feature_max)
)

indices = np.argsort(importance)[-20:][::-1]

for i in indices:

    print(
        f"Feature {i:04d} | "
        f"Min={feature_min[i]:.3e} | "
        f"Max={feature_max[i]:.3e}"
    )

print("\nInspection terminée.")

del X, y

import numpy as np

DATA_DIR = r"D:\datasets\ember_small"

N_SAMPLES = 200_000
N_FEATURES = 2568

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

# Features à examiner
indices = [722] + list(range(2440, 2471))

print("\n========== ANALYSE DES FEATURES ==========")

for idx in indices:

    col = np.asarray(X[:, idx])

    q = np.percentile(
        col,
        [0, 25, 50, 75, 95, 99, 99.9, 100]
    )

    print(f"\nFEATURE {idx}")
    print("Min      :", q[0])
    print("Q25      :", q[1])
    print("Médiane  :", q[2])
    print("Q75      :", q[3])
    print("Q95      :", q[4])
    print("Q99      :", q[5])
    print("Q99.9    :", q[6])
    print("Max      :", q[7])

    print("Négatifs :", np.sum(col < 0))
    print("> 1 milliard :", np.sum(np.abs(col) > 1e9))

print("\n========== ÉCHANTILLON 6713 ==========")

print("Label :", y[6713])
print(X[6713, 2440:2471])

print("\n========== ÉCHANTILLON 61835 ==========")

print("Label :", y[61835])
print("Feature 722 :", X[61835, 722])
print("Features 2440-2470 :")
print(X[61835, 2440:2471])

print("\nAnalyse terminée.")

del X, y

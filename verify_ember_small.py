import os
import numpy as np

DATASET = r"D:\datasets\ember_small_verified"

X_PATH = os.path.join(DATASET, "X_train.npy")
Y_PATH = os.path.join(DATASET, "y_train.npy")

print("========== VERIFICATION EMBER ==========")

X = np.load(X_PATH, mmap_mode="r")
y = np.load(Y_PATH, mmap_mode="r")

print("\nDimensions :")
print("X :", X.shape)
print("y :", y.shape)

print("\nTypes :")
print("X :", X.dtype)
print("y :", y.dtype)

print("\nRépartition des classes :")
labels, counts = np.unique(y, return_counts=True)

for label, count in zip(labels, counts):
    nom = "Sains" if label == 0 else "Malwares"
    print(f"{nom} : {count}")

print("\nVérification numérique :")
print("NaN :", np.isnan(X).sum())
print("Inf :", np.isinf(X).sum())
print("Minimum :", X.min())
print("Maximum :", X.max())

print("\n========== FIN VERIFICATION ==========")
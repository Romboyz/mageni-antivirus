import numpy as np
import os

x_path = r"D:\datasets\ember\X_train.dat"

# Vérifie la taille du fichier
size = os.path.getsize(x_path)
print(f"Taille du fichier : {size} octets")

# Essaie de lire 10 valeurs en float32
print("\n--- float32 ---")
print(np.fromfile(x_path, dtype=np.float32, count=10))

# Essaie de lire 10 valeurs en float64
print("\n--- float64 ---")
print(np.fromfile(x_path, dtype=np.float64, count=10))

# Calcule le nombre d'échantillons possibles
for dtype, name in [(np.float32, "float32"), (np.float64, "float64")]:
    nb_valeurs = size // np.dtype(dtype).itemsize
    print(f"\nSi {name} : {nb_valeurs} valeurs totales")
    for nf in [2381, 2568]:
        print(f"  → {nb_valeurs // nf} échantillons de {nf} features")
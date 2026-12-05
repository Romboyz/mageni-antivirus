import numpy as np

X = np.load(r"D:\datasets\ember\X_train_small.npy")
print(f"Shape : {X.shape}")
print(f"Min : {X.min()}, Max : {X.max()}")
print(f"Moyenne : {X.mean():.6f}")
print(f"Pourcentage de zéros : {(X == 0).mean() * 100:.2f}%")

# Vérifie si les features sont constantes
print(f"Nombre de colonnes avec variance > 0 : {np.sum(X.std(axis=0) > 0)}")
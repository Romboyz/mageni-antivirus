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

print("========== INSPECTION EMBER ==========")

print("Shape :", X.shape)
print("Type :", X.dtype)

print("\nValeurs globales :")
print("Min :", np.nanmin(X))
print("Max :", np.nanmax(X))

print("\nValeurs non finies :")
print("NaN :", np.isnan(X).sum())
print("Inf :", np.isinf(X).sum())

print("\nPremières caractéristiques :")

for i in range(20):

    col = X[:, i]

    print(
        f"Feature {i:04d} | "
        f"Min={np.nanmin(col):.3f} | "
        f"Max={np.nanmax(col):.3f} | "
        f"Moyenne={np.nanmean(col):.3f}"
    )

del X

print("\nInspection terminée.")

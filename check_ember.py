import os
import numpy as np

DATA_DIR = r"D:\datasets\ember_small"
FEATURES = 2568

for name in ["X_train.dat", "y_train.dat"]:

    path = os.path.join(DATA_DIR, name)

    size = os.path.getsize(path)

    print("\n==============================")
    print(name)
    print("==============================")

    print("Taille :", size, "octets")

    if name.startswith("X_"):

        print("Valeurs float32 :", size // 4)

        print("Reste modulo 2568 :",
              (size // 4) % FEATURES)

        print("Échantillons théoriques :",
              (size // 4) / FEATURES)

    else:

        y = np.memmap(
            path,
            dtype=np.int32,
            mode="r"
        )

        labels, counts = np.unique(
            y,
            return_counts=True
        )

        print("\nDistribution des labels :")

        for label, count in zip(labels, counts):
            print(f"Label {label} : {count}")

        del y
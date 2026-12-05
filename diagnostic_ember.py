import os
import numpy as np

DATA_DIR = r"D:\datasets\ember"

files = [
    "X_train.dat",
    "y_train.dat",
    "X_test.dat",
    "y_test.dat"
]

FEATURES = 2568

for filename in files:
    path = os.path.join(DATA_DIR, filename)

    if not os.path.exists(path):
        print(f"\n{filename} : INTROUVABLE")
        continue

    size = os.path.getsize(path)

    print(f"\n========== {filename} ==========")
    print(f"Taille : {size:,} octets")

    if filename.startswith("X_"):
        print(f"Nombre de float32 : {size // 4:,}")
        print(f"Reste après division : {(size // 4) % FEATURES}")

        if size % 4 == 0:
            print(f"Nombre de lignes théorique : "
                  f"{(size // 4) / FEATURES}")
    else:
        print(f"Nombre de labels int32 : {size // 4:,}")
        print(f"Reste en octets : {size % 4}")

        if size % 4 == 0:
            labels = np.memmap(path, dtype=np.int32, mode="r")
            unique, counts = np.unique(labels, return_counts=True)

            print("Distribution des labels :")
            for label, count in zip(unique, counts):
                print(f"Label {label} : {count:,}")

            del labels
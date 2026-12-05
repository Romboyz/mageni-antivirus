import numpy as np

# Ouvre le fichier en brut
with open(r"D:\datasets\ember\X_train.dat", "rb") as f:
    # Lit les 100 premiers octets
    header = f.read(100)
    print("Premiers octets (hex) :", header[:20].hex())
    print("Premiers octets (décimal) :", list(header[:20]))

# Essaie différents types
for dtype in [np.float32, np.float64, np.int32, np.int64, np.uint8]:
    try:
        data = np.fromfile(r"D:\datasets\ember\X_train.dat", dtype=dtype, count=10)
        print(f"{dtype.__name__} : {data}")
    except Exception as e:
        print(f"{dtype.__name__} : erreur {e}")
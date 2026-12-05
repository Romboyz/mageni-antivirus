"""
Génère une icône Mageni (bouclier bleu + croix dorée).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from PIL import Image, ImageDraw
except ImportError:
    print("❌ Pillow non installé. Lance : pip install Pillow")
    sys.exit(1)


def create_icon(size=256):
    """Crée l'icône Mageni."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Couleurs
    bg = (26, 29, 41, 255)         # Bleu nuit
    border = (74, 144, 226, 255)   # Bleu accent
    gold = (201, 162, 39, 255)     # Or
    
    # Marges
    m = size // 12
    
    # Dessine le bouclier
    points = [
        (m * 2, m * 1),
        (size - m * 2, m * 1),
        (size - m * 1, size // 2),
        (size // 2, size - m * 1),
        (m * 1, size // 2),
    ]
    
    # Fond du bouclier
    draw.polygon(points, fill=bg)
    
    # Bordure épaisse
    border_width = max(2, size // 48)
    draw.polygon(points, outline=border, width=border_width)
    
    # Croix dorée au centre
    cx = size // 2
    cy = size // 2 - m // 2
    arm = size // 5
    thickness = max(4, size // 16)
    
    # Barre verticale
    draw.rectangle(
        [cx - thickness // 2, cy - arm, 
         cx + thickness // 2, cy + arm],
        fill=gold
    )
    
    # Barre horizontale
    draw.rectangle(
        [cx - arm, cy - thickness // 2, 
         cx + arm, cy + thickness // 2],
        fill=gold
    )
    
    return img


def main():
    print("🎨 Création de l'icône Mageni...\n")
    
    # Tailles pour le .ico multi-résolution
    sizes = [16, 24, 32, 48, 64, 128, 256]
    images = [create_icon(s) for s in sizes]
    
    # Sauvegarde en .ico
    output = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "icon.ico"
    )
    
    # Le plus grand sert de base
    images[-1].save(
        output,
        format='ICO',
        sizes=[(s, s) for s in sizes]
    )
    
    print(f"✅ Icône créée : {output}")
    print(f"   Tailles : {sizes}")
    
    # Sauvegarde aussi en PNG pour vérif
    png_output = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "icon.png"
    )
    images[-1].save(png_output, format='PNG')
    print(f"✅ PNG créé : {png_output}")


if __name__ == "__main__":
    main()
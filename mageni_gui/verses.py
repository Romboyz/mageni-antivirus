"""
Versets bibliques rotatifs pour Mageni.

Fournit un verset de manière rotative (change à chaque lancement
ou périodiquement). Les versets sont choisis pour leur ton
d'encouragement, de sagesse ou de protection - en lien avec
la mission d'un antivirus (protéger, veiller, garder).

Note : on évite tout prosélytisme. Le verset est discret, à but
d'inspiration personnelle pour l'utilisateur.
"""

import random
from typing import List, Dict


# ============================================================================
# VERSETS
# ============================================================================

# Chaque verset : (référence, texte, thème)
# Thèmes : protection, vigilance, sagesse, paix, force
VERSES: List[Dict[str, str]] = [
    {
        "ref": "Psaume 91:11",
        "text": "Car il ordonnera à ses anges de te garder dans toutes tes voies.",
        "theme": "protection"
    },
    {
        "ref": "Proverbes 4:23",
        "text": "Garde ton cœur plus que toute autre chose, car de lui vient la vie.",
        "theme": "vigilance"
    },
    {
        "ref": "1 Pierre 5:8",
        "text": "Soyez sobres, veillez. Votre adversaire, le diable, rôde comme un lion rugissant.",
        "theme": "vigilance"
    },
    {
        "ref": "Psaume 121:7",
        "text": "L'Éternel te gardera de tout mal, il gardera ton âme.",
        "theme": "protection"
    },
    {
        "ref": "Matthieu 5:9",
        "text": "Heureux ceux qui procurent la paix, car ils seront appelés fils de Dieu !",
        "theme": "paix"
    },
    {
        "ref": "Ésaïe 41:10",
        "text": "Ne crains rien, car je suis avec toi ; ne regarde pas avec inquiétude, car je suis ton Dieu.",
        "theme": "force"
    },
    {
        "ref": "Jean 14:27",
        "text": "Je vous laisse la paix, je vous donne ma paix.",
        "theme": "paix"
    },
    {
        "ref": "Proverbes 2:6",
        "text": "Car l'Éternel donne la sagesse ; de sa bouche sortent la connaissance et l'intelligence.",
        "theme": "sagesse"
    },
    {
        "ref": "Psaume 46:1",
        "text": "Dieu est pour nous un refuge et un appui, un secours qui ne manque jamais dans la détresse.",
        "theme": "protection"
    },
    {
        "ref": "Jacques 1:5",
        "text": "Si quelqu'un d'entre vous manque de sagesse, qu'il la demande à Dieu.",
        "theme": "sagesse"
    },
    {
        "ref": "Philippiens 4:6-7",
        "text": "Ne vous inquiétez de rien ; mais en toute chose faites connaître vos besoins à Dieu par des prières.",
        "theme": "paix"
    },
    {
        "ref": "Psaume 23:4",
        "text": "Quand je marche dans la vallée de l'ombre de la mort, je ne crains aucun mal, car tu es avec moi.",
        "theme": "force"
    },
    {
        "ref": "Romains 12:21",
        "text": "Ne te laisse pas vaincre par le mal, mais surmonte le mal par le bien.",
        "theme": "force"
    },
    {
        "ref": "Psaume 119:105",
        "text": "Ta parole est une lampe à mes pieds, et une lumière sur mon sentier.",
        "theme": "sagesse"
    },
    {
        "ref": "Éphésiens 6:11",
        "text": "Revêtez-vous de toutes les armes de Dieu, afin de pouvoir tenir ferme contre les ruses du diable.",
        "theme": "protection"
    },
]

# Message d'accueil personnalisé
WELCOME_MESSAGES = [
    "Que la paix soit avec vous.",
    "Bienvenue. Que votre système soit protégé.",
    "Soyez vigilant, mais sans crainte.",
    "Une nouvelle journée pour veiller.",
]


# ============================================================================
# FONCTIONS
# ============================================================================

def get_random_verse() -> Dict[str, str]:
    """
    Retourne un verset biblique aléatoire.
    
    Returns:
        Dictionnaire avec 'ref', 'text' et 'theme'
    """
    return random.choice(VERSES)


def get_daily_verse() -> Dict[str, str]:
    """
    Retourne un verset cohérent pour la journée.
    
    Utilise le jour de l'année pour choisir, ce qui donne
    le même verset toute la journée (change à minuit).
    
    Returns:
        Dictionnaire avec 'ref', 'text' et 'theme'
    """
    from datetime import datetime
    day_of_year = datetime.now().timetuple().tm_yday
    index = day_of_year % len(VERSES)
    return VERSES[index]


def get_welcome_message() -> str:
    """Retourne un message d'accueil aléatoire."""
    return random.choice(WELCOME_MESSAGES)


def get_verse_by_theme(theme: str) -> List[Dict[str, str]]:
    """
    Récupère tous les versets d'un thème.
    
    Args:
        theme: 'protection', 'vigilance', 'paix', 'sagesse', 'force'
    
    Returns:
        Liste des versets correspondants
    """
    return [v for v in VERSES if v.get('theme') == theme]


# ============================================================================
# TEST
# ============================================================================

if __name__ == "__main__":
    print("\n" + "="*60)
    print("🧪 TEST DES VERSETS")
    print("="*60 + "\n")
    
    print("📖 Verset du jour :")
    verse = get_daily_verse()
    print(f"   \"{verse['text']}\"")
    print(f"   — {verse['ref']} ({verse['theme']})\n")
    
    print("📖 Versets aléatoires (5) :")
    for i in range(5):
        v = get_random_verse()
        print(f"   [{i+1}] {v['ref']} : {v['text'][:50]}...")
    
    print("\n📊 Versets par thème :")
    for theme in ['protection', 'vigilance', 'paix', 'sagesse', 'force']:
        count = len(get_verse_by_theme(theme))
        print(f"   {theme:12} : {count}")
    
    print("\n💬 Message d'accueil :")
    print(f"   \"{get_welcome_message()}\"")
    
    print("\n" + "="*60)
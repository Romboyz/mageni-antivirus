# 🛡️ Mageni Antivirus

> **Protection professionnelle avec foi et rigueur**

Antivirus moderne en Python conçu pour Windows, avec interface graphique,
protection temps réel, analyse comportementale et quarantaine sécurisée.

[![Version](https://img.shields.io/badge/version-2.0.0-blue)]()
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)]()
[![License](https://img.shields.io/badge/license-MIT-green)]()

---

## ✨ Fonctionnalités

### 🔍 Analyse
- **Analyse rapide** : dossiers critiques (~2 min)
- **Analyse complète** : tous les disques (~1-3 h)
- **Analyse personnalisée** : fichier ou dossier au choix
- **Analyse USB automatique** : au branchement d'une clé

### 🦠 Détection
- **Signatures SHA256** : base de malwares connus
- **Heuristique** : 10 règles comportementales
- **Analyse comportementale** : surveillance des processus
- **Cache intelligent** : scans x10 plus rapides

### 🛡️ Protection
- **Quarantaine chiffrée** : fichiers isolés et inoffensifs
- **Suppression sécurisée** : écrasement DoD 3 passes
- **Auto-quarantaine** : neutralisation automatique
- **Terminaison processus** : blocage des menaces actives
- **Protection temps réel** : 5 dossiers surveillés

### 📊 Gestion
- **Historique** : tous vos scans et menaces
- **Alertes** : centralisées et filtrables
- **Rapports** : export et visualisation
- **Planification** : analyses automatiques

### 🔄 Mises à jour
- Signatures et règles téléchargeables
- Vérification d'intégrité SHA256
- Backup automatique

### 🎨 Interface
- 9 vues complètes
- Thème sombre professionnel
- Icône systray Windows
- Notifications popup
- Verset biblique quotidien

---

## 🚀 Installation rapide

### Prérequis
- Windows 10 ou 11
- Python 3.10+ (pour la version source)

### Option 1 : Utiliser le `.exe` (recommandé)

1. Téléchargez le dossier `dist/Mageni/`
2. Lancez `Mageni.exe`
3. C'est tout ! Aucune installation requise.

### Option 2 : Depuis les sources

```bash
# Clonez le dépôt
git clone https://github.com/mageni/antivirus.git
cd antivirus

# Créez un environnement virtuel
python -m venv venv
venv\Scripts\activate

# Installez les dépendances
pip install -r requirements.txt

# Lancez l'interface graphique
python mageni_gui.py

---

## ⚠️ AVERTISSEMENT IMPORTANT

**Mageni Antivirus est un projet éducatif et expérimental.**

Il ne remplace **PAS** un antivirus commercial (Windows Defender, Kaspersky,
Bitdefender, etc.). Il est conçu pour :
- Démontrer des concepts de sécurité (détection, quarantaine, chiffrement)
- Servir de support pédagogique
- Expérimenter avec Python, Tkinter, scikit-learn et la sécurité système

**Ne l'utilisez PAS comme seule protection sur une machine de production.**

L'IA locale est **désactivée par défaut** car le modèle actuel est entraîné
sur des données synthétiques et génère des faux positifs. Elle sera
réactivée après migration vers un modèle entraîné sur données réelles
(EMBER/XGBoost).

**Utilisez Mageni en complément de votre antivirus principal.**

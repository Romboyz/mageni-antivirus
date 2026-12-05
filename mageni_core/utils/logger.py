
# Module de journalisation (logging) pour Mageni Antivirus.

import logging
import os
from datetime import datetime

# Cette variable stocke l'instance unique du logger
_logger_instance = None

# CONFIGURATION DU LOGGER

class MageniLogger:
    
    def __init__(self, log_dir: str = "data/logs", log_level: int = logging.INFO):

        # Stocke le dossier des logs
            # Utilise le chemin absolu depuis config
        try:
            from config import LOGS_DIR
            self.log_dir = LOGS_DIR
        except ImportError:
            self.log_dir = log_dir
        
        # Crée le dossier de logs s'il n'existe pas
        os.makedirs(self.log_dir, exist_ok=True)
        
        # Crée le logger principal (mageni' est le nom unique de notre logger)
        self.logger = logging.getLogger('mageni')
        
        # Définit le niveau minimum des messages à enregistrer
        self.logger.setLevel(log_level)
        
        # Empêche la propagation aux loggers parents (Sans cela, les messages apparaîtraient en double)
        self.logger.propagate = False
        
        # Vérifie si le logger a déjà des handlers (évite d'ajouter des handlers en double)
        if not self.logger.handlers:
            # Ajoute les handlers (sorties)
            self._setup_console_handler()
            self._setup_file_handler()
    
    def _setup_console_handler(self):
        # Crée un handler pour la sortie console
        console_handler = logging.StreamHandler()
        
        # La console montre tout (même le DEBUG)
        console_handler.setLevel(logging.DEBUG)
        
        # Définit le format des messages dans la console
        console_format = logging.Formatter(
            '%(asctime)s - %(levelname)-8s - %(message)s',
            datefmt='%H:%M:%S'
        )
        
        # Applique le format au handler
        console_handler.setFormatter(console_format)
        
        # Ajoute le handler au logger
        self.logger.addHandler(console_handler)
    
    def _setup_file_handler(self):
        # Crée un nom de fichier avec la date du jour
        date_str = datetime.now().strftime('%Y_%m_%d')
        log_filename = f"mageni_{datetime.now().strftime('%Y_%m_%d')}.log"
        
        # Chemin complet du fichier
        log_filepath = os.path.join(self.log_dir, log_filename)
        
        # Crée un handler pour écrire dans le fichier (encoding='utf-8' permet les caractères spéciaux (emoji, accents))
        file_handler = logging.FileHandler(log_filepath, encoding='utf-8')
        
        # Le fichier enregistre tout
        file_handler.setLevel(logging.DEBUG)
        
        # Format détaillé pour le fichier
        file_format = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - [%(filename)s:%(lineno)d] - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # Applique le format
        file_handler.setFormatter(file_format)
        
        # Ajoute le handler
        self.logger.addHandler(file_handler)
    
    def get_logger(self):
        #Retourne l'instance du logger configurée.
        return self.logger

    # FONCTION D'ACCÈS GLOBALE

def get_logger():

    # Accès à la variable globale
    global _logger_instance
        
    # Si le logger n'existe pas encore, on le crée
    if _logger_instance is None:
        # Crée l'instance MageniLogger
        mageni_logger = MageniLogger()
        # Récupère le logger configuré
        _logger_instance = mageni_logger.get_logger()
        
    # Retourne l'instance (nouvelle ou existante)
    return _logger_instance

    # POINT D'ENTRÉE POUR LES TESTS

if __name__ == "__main__":
    """
    Code exécuté uniquement quand on lance ce fichier directement.
    
    C'est notre zone de test pour vérifier que tout fonctionne.
    """
        
    print("\n" + "="*60)
    print("🧪 TEST DU SYSTÈME DE LOGGING MAGENI")
    print("="*60 + "\n")
        
    # Récupère le logger
    logger = get_logger()
        
    # Affiche des informations sur le logger
    print(f"📁 Dossier des logs : data/logs/")
    print(f"📝 Fichier du jour : mageni_{datetime.now().strftime('%Y_%m_%d')}.log")
    print(f"👋 Nombre de handlers : {len(logger.handlers)}")
    print(f"📊 Niveau de logging : {logging.getLevelName(logger.level)}")
    print("\n" + "-"*60 + "\n")
        
    # Test de tous les niveaux de logging
    logger.debug("🐛 Message de DEBUG - pour le développement")
    logger.info("ℹ️  Message INFO - fonctionnement normal")
    logger.warning("⚠️  Message WARNING - attention")
    logger.error("❌ Message ERROR - une erreur s'est produite")
    logger.critical("🚨 Message CRITICAL - problème majeur !")
        
    print("\n" + "="*60)
    print("✅ TEST TERMINÉ AVEC SUCCÈS !")
    print("📂 Vérifiez le dossier 'data/logs/' pour le fichier journal")
    print("="*60 + "\n")
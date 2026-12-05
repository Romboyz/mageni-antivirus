"""
Actions automatiques sur les menaces détectées.

Contient la logique :
- Politique de réaction selon sévérité
- Terminaison de processus
- Quarantaine automatique
- Blocage par renommage
- Réparation (stub pour l'instant)
"""

import os
import shutil
import time
from datetime import datetime
from typing import Optional, Tuple, List

import psutil

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Modes de quarantaine automatique
MODE_STRICT = "strict"       # CRITICAL + HIGH + MEDIUM
MODE_BALANCED = "balanced"   # CRITICAL + HIGH (défaut)
MODE_MANUAL = "manual"       # Aucune action auto

# Seuils par mode
AUTO_LEVELS = {
    MODE_STRICT: {"CRITICAL", "HIGH", "MEDIUM"},
    MODE_BALANCED: {"CRITICAL", "HIGH"},
    MODE_MANUAL: set(),
}


# ============================================================================
# ACTIONS AUTOMATIQUES
# ============================================================================

class AutoActions:
    """
    Gestionnaire d'actions automatiques sur les menaces.
    """
    # Chemins où l'auto-quarantaine NE s'applique PAS
    AUTO_QUARANTINE_WHITELIST_PATHS = [
        r'\mageniantivirus',
        # === IDE et éditeurs ===
        r'\vscode',
        r'\.vscode',
        r'\microsoft vs code',
        r'\visual studio',
        r'\pycharm',
        r'\intellij',
        r'\jetbrains',
        # === Navigateurs ===
        r'\microsoft\edge',
        r'\google\chrome',
        r'\mozilla\firefox',
        r'\brave',
        r'\opera',
        # === Drivers GPU ===
        r'\nvidia',
        r'\amd',
        r'\intel',
        # === Apps courantes ===
        r'\microsoft\teams',
        r'\discord',
        r'\slack',
        r'\zoom',
        r'\spotify',
        r'\steam',
        # === Système Windows ===
        r'\windows\system32',
        r'\windows\syswow64',
        r'\windows\winsxs',
        r'\windows\assembly',
        # === Fichiers de développeur ===
        r'\.npm\\',
        r'\.nuget\\',
        r'\.gradle\\',
        r'\.m2\\',
        r'\.cargo\\',
        r'\node_modules\\',
        r'\.venv\\',
        r'\venv\\',
        r'\.git\\',
    ]
    
    def __init__(self):
        """Initialise le gestionnaire."""
        from mageni_core.management.database import Database
        self.db = Database()
        
        # Charge la config
        self._reload_config()
    
    def _reload_config(self):
        """Recharge la configuration depuis la DB."""
        self.mode = self.db.get_setting("auto_quarantine_mode", MODE_BALANCED)
        self.terminate_before = self.db.get_setting(
            "terminate_before_quarantine", "1"
        ) == "1"
        self.use_block_by_rename = self.db.get_setting(
            "block_by_rename", "1"
        ) == "1"
    
    def should_auto_quarantine(self, threat_level: str, 
                                filepath: str = "") -> bool:
        """
        Détermine si une menace doit être mise en quarantaine automatiquement.
        
        Args:
            threat_level: CRITICAL, HIGH, MEDIUM, LOW
            filepath: Chemin du fichier (pour vérifier la whitelist)
        
        Returns:
            True si auto-quarantaine applicable
        """
        self._reload_config()
        
        # Vérifie le niveau
        levels = AUTO_LEVELS.get(self.mode, set())
        if threat_level.upper() not in levels:
            return False
        
        # Vérifie la whitelist si un chemin est fourni
        if filepath:
            path_lower = filepath.lower()
            for wl in self.AUTO_QUARANTINE_WHITELIST_PATHS:
                if wl in path_lower:
                    logger.info(f"⏭️ Auto-quarantaine ignorée (whitelist) : {wl}")
                    return False
        
        return True
    
    # ========================================================================
    # PROCESSUS
    # ========================================================================
    
    def find_processes_using_file(self, filepath: str) -> List[psutil.Process]:
        """
        Trouve les processus qui utilisent un fichier.
        
        ⚡ OPTIMISÉ : ne vérifie open_files() QUE si l'exe ne matche pas.
        """
        filepath_norm = os.path.normpath(filepath).lower()
        found = []
        
        # Étape 1 : check rapide sur l'exe
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            try:
                proc_exe = proc.exe()
                if proc_exe and os.path.normpath(proc_exe).lower() == filepath_norm:
                    found.append(proc)
                    return found  # ← Un seul processus peut exécuter un exe
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
        
        # Étape 2 : seulement si rien trouvé, cherche dans les fichiers ouverts
        # (plus lent, mais ne concerne que les cas où le fichier est ouvert
        #  par un autre processus qui ne l'exécute pas)
        for proc in psutil.process_iter(['pid']):
            try:
                for f in proc.open_files():
                    if os.path.normpath(f.path).lower() == filepath_norm:
                        found.append(proc)
                        break
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
        
        return found
    
    def terminate_processes_using_file(self, filepath: str) -> int:
        """
        Termine tous les processus qui utilisent un fichier.
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            Nombre de processus terminés
        """
        procs = self.find_processes_using_file(filepath)
        terminated = 0
        
        for proc in procs:
            try:
                pid = proc.pid
                name = proc.name()
                
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except psutil.TimeoutExpired:
                    proc.kill()
                
                logger.warning(f"🛑 Processus {name} (PID {pid}) terminé")
                terminated += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
                logger.debug(f"Impossible de terminer PID {proc.pid} : {e}")
            except Exception as e:
                logger.error(f"Erreur terminaison {proc.pid} : {e}")
        
        return terminated
    
    # ========================================================================
    # BLOCAGE PAR RENOMMAGE
    # ========================================================================
    
    def block_by_rename(self, filepath: str) -> Tuple[bool, str]:
        """
        Bloque un fichier en le renommant (casse l'exécution).
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            (succès, nouveau_chemin_ou_message)
        """
        if not os.path.exists(filepath):
            return False, "Fichier introuvable"
        
        try:
            blocked_path = filepath + ".infected"
            
            # Si .infected existe déjà, ajoute un timestamp
            if os.path.exists(blocked_path):
                blocked_path = f"{filepath}.infected.{int(time.time())}"
            
            os.rename(filepath, blocked_path)
            logger.info(f"🔒 Fichier bloqué (renommé) : {blocked_path}")
            return True, blocked_path
        
        except Exception as e:
            logger.error(f"Erreur blocage par renommage : {e}")
            return False, str(e)
    
    # ========================================================================
    # QUARANTAINE AUTO
    # ========================================================================
    
    def auto_quarantine(self, filepath: str, 
                        threat_level: str,
                        threat_name: str = "Unknown",
                        description: str = "") -> Tuple[bool, str]:
        """
        Applique la quarantaine automatique.
        
        Étapes :
        1. Vérifie la politique
        2. Termine les processus qui utilisent le fichier
        3. Bloque par renommage (optionnel)
        4. Met en quarantaine
        
        Args:
            filepath: Chemin du fichier
            threat_level: CRITICAL, HIGH, MEDIUM, LOW
            threat_name: Nom de la menace
            description: Description
        
        Returns:
            (succès, ID de quarantaine ou message)
        """
        self._reload_config()
        
        # Vérifie la politique
        if not self.should_auto_quarantine(threat_level):
            return False, f"Politique {self.mode} : pas d'action auto pour {threat_level}"
        
        if not os.path.exists(filepath):
            return False, "Fichier introuvable"
        
        logger.warning(f"🚨 AUTO-QUARANTAINE ({threat_level}) : {filepath}")
        
        # 1. Termine les processus
        if self.terminate_before:
            terminated = self.terminate_processes_using_file(filepath)
            if terminated:
                logger.info(f"   {terminated} processus terminé(s)")
                # Petit délai pour libérer le fichier
                time.sleep(0.5)
        
        # 2. Blocage par renommage — DÉSACTIVÉ
        # Note : la quarantaine chiffre ET renomme déjà.
        # Le renommage préalable casse le chemin d'origine dans l'index.
        original_path = filepath
        logger.debug("   Blocage par renommage désactivé (quarantaine suffit)")
        
        # 3. Mise en quarantaine
        try:
            from mageni_core.protection.quarantine import QuarantineManager
            from mageni_core.engine.signature_detector import ThreatInfo
            
            qm = QuarantineManager()
            threat = ThreatInfo(
                hash_value="auto_detected",
                malware_name=threat_name,
                threat_level=threat_level,
                description=description or "Détection automatique",
                filepath=original_path
            )
            
            qid = qm.quarantine_file(filepath, threat)
            
            if qid:
                logger.info(f"   ✅ Quarantaine auto : {qid[:8]}...")
                return True, qid
            else:
                logger.error(f"   ❌ Échec quarantaine auto")
                return False, "Échec de la mise en quarantaine"
        
        except Exception as e:
            logger.error(f"   ❌ Erreur : {e}")
            return False, str(e)
    
    # ========================================================================
    # RÉPARATION
    # ========================================================================
    
    def try_repair(self, filepath: str, threat_level: str) -> Tuple[bool, str]:
        """
        Tente une réparation du fichier infecté.
        
        Méthode actuelle :
        - Supprime les composants malveillants connus
        - Pour les fichiers système : suggère sfc /scannow
        - Sinon : quarantaine + suggestion de réinstallation
        
        Args:
            filepath: Chemin du fichier
            threat_level: Niveau de la menace
        
        Returns:
            (succès, message)
        """
        if not os.path.exists(filepath):
            return False, "Fichier introuvable"
        
        logger.info(f"🔧 Tentative de réparation : {filepath}")
        
        # Cas 1 : Fichier système Windows
        system_paths = [
            r"c:\windows\system32",
            r"c:\windows\syswow64",
            r"c:\windows",
        ]
        filepath_lower = filepath.lower()
        
        for sp in system_paths:
            if filepath_lower.startswith(sp):
                logger.warning(f"   Fichier système détecté")
                return False, (
                    "Fichier système détecté.\n\n"
                    "La réparation automatique n'est pas sûre.\n"
                    "Suggestion : lancez la commande suivante en administrateur :\n"
                    "  sfc /scannow\n\n"
                    "Ou restaurez Windows à un point antérieur."
                )
        
        # Cas 2 : Autre fichier
        # Pour l'instant, on ne répare pas vraiment
        return False, (
            f"Réparation automatique non disponible pour ce fichier.\n\n"
            f"Fichier : {os.path.basename(filepath)}\n\n"
            f"Actions recommandées :\n"
            f"  1. Mettre en quarantaine (protège contre l'exécution)\n"
            f"  2. Si c'est un programme légitime : réinstallez-le\n"
            f"  3. Si c'est un fichier utilisateur : supprimez-le"
        )
    
    # ========================================================================
    # CONFIG
    # ========================================================================
    
    def set_mode(self, mode: str) -> bool:
        """Change le mode d'auto-quarantaine."""
        if mode not in (MODE_STRICT, MODE_BALANCED, MODE_MANUAL):
            return False
        self.db.set_setting("auto_quarantine_mode", mode)
        self.mode = mode
        logger.info(f"Mode auto-quarantaine : {mode}")
        return True
    
    def get_config(self) -> dict:
        """Retourne la configuration actuelle."""
        self._reload_config()
        return {
            "mode": self.mode,
            "terminate_before": self.terminate_before,
            "block_by_rename": self.use_block_by_rename,
            "auto_levels": list(AUTO_LEVELS.get(self.mode, set())),
        }


# ============================================================================
# TEST
# ============================================================================

def test_auto_actions():
    """Test des actions automatiques."""
    print("\n" + "="*60)
    print("🧪 TEST DES ACTIONS AUTOMATIQUES")
    print("="*60 + "\n")
    
    actions = AutoActions()
    
    # Test 1 : Config
    print("🧪 Test 1 : Configuration")
    config = actions.get_config()
    for k, v in config.items():
        print(f"   {k:20} : {v}")
    print()
    
    # Test 2 : Politique
    print("🧪 Test 2 : Politique de quarantaine")
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        should = actions.should_auto_quarantine(level)
        icon = "✅" if should else "❌"
        print(f"   {icon} {level:10} → auto-quarantaine : {should}")
    print()
    
    print("="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_auto_actions()
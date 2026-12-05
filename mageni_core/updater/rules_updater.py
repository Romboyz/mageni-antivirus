"""
Module de mise à jour des règles heuristiques pour Mageni Antivirus.

Fonctionnalités :
- Téléchargement HTTP(S) des règles JSON
- Validation stricte du schéma JSON
- Vérification des règles individuelles (regex, types)
- Backup automatique
- Sauvegarde atomique

Notions utilisées :
- Validation JSON via schéma
- Compilation préalable des regex (test)
- Sauvegarde atomique
"""

import os
import re
import json
import shutil
from datetime import datetime
from typing import Optional, Tuple, Dict, Any, List

import requests

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

DEFAULT_RULES_URL = "https://raw.githubusercontent.com/mageni/rules/main/heuristic_rules.json"

RULES_FILE = "data/rules/heuristic_rules.json"
RULES_META = "data/rules/rules_meta.json"

REQUEST_TIMEOUT = 30
MAX_RULES_SIZE = 5 * 1024 * 1024  # 5 Mo
USER_AGENT = "Mageni-Antivirus/1.0"

# Types de conditions supportés
VALID_CONDITION_TYPES = {
    'path_pattern', 'filename_pattern', 'content_pattern',
    'attribute_check', 'size_check'
}

# Niveaux de sévérité valides
VALID_SEVERITIES = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'}


# ============================================================================
# RULES UPDATER
# ============================================================================

class RulesUpdater:
    """
    Gestionnaire de mise à jour des règles heuristiques.
    """
    
    def __init__(self,
                 rules_url: str = DEFAULT_RULES_URL,
                 rules_file: str = RULES_FILE):
        """
        Initialise le gestionnaire de mise à jour.
        
        Args:
            rules_url: URL de téléchargement
            rules_file: Chemin du fichier local
        """
        self.rules_url = rules_url
        self.rules_file = rules_file
        self.backup_file = rules_file + ".backup"
        self.meta_file = RULES_META
        
        os.makedirs(os.path.dirname(rules_file), exist_ok=True)
    
    # ========================================================================
    # MÉTADONNÉES
    # ========================================================================
    
    def _load_local_meta(self) -> dict:
        """Charge les métadonnées locales."""
        if os.path.exists(self.meta_file):
            try:
                with open(self.meta_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                pass
        
        return {"version": "0.0.0", "last_updated": None, "rules_count": 0}
    
    def _save_local_meta(self, meta: dict) -> None:
        """Sauvegarde les métadonnées locales."""
        try:
            with open(self.meta_file, 'w', encoding='utf-8') as f:
                json.dump(meta, f, indent=2)
        except IOError as e:
            logger.error(f"❌ Impossible de sauvegarder les métadonnées : {e}")
    
    # ========================================================================
    # VALIDATION
    # ========================================================================
    
    def _validate_rule(self, rule: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Valide une règle individuelle.
        
        Args:
            rule: Dictionnaire de la règle
        
        Returns:
            (valide, message d'erreur)
        """
        # Champs obligatoires
        if 'id' not in rule:
            return False, "Champ 'id' manquant"
        
        if 'conditions' not in rule:
            return False, "Champ 'conditions' manquant"
        
        # Sévérité valide
        severity = rule.get('severity', 'MEDIUM')
        if severity not in VALID_SEVERITIES:
            return False, f"Sévérité invalide : {severity}"
        
        # Type de condition valide
        conditions = rule.get('conditions', {})
        condition_type = conditions.get('type')
        if condition_type not in VALID_CONDITION_TYPES:
            return False, f"Type de condition invalide : {condition_type}"
        
        # Compile les regex pour vérifier qu'elles sont valides
        patterns = conditions.get('patterns', [])
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as e:
                return False, f"Regex invalide '{pattern}' : {e}"
        
        return True, "OK"
    
    def _validate_rules_content(self, content: str) -> Tuple[bool, int, str]:
        """
        Valide le contenu JSON complet.
        
        Args:
            content: Contenu JSON sous forme de chaîne
        
        Returns:
            (valide, nombre_règles, message)
        """
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            return False, 0, f"JSON invalide : {e}"
        
        # Vérifie la structure racine
        if not isinstance(data, dict):
            return False, 0, "La racine doit être un objet JSON"
        
        rules = data.get('rules')
        if not isinstance(rules, list):
            return False, 0, "Champ 'rules' manquant ou invalide"
        
        if not rules:
            return False, 0, "Aucune règle trouvée"
        
        # Valide chaque règle
        valid_count = 0
        invalid_rules = []
        
        for i, rule in enumerate(rules):
            ok, msg = self._validate_rule(rule)
            if ok:
                valid_count += 1
            else:
                invalid_rules.append(f"Règle #{i} : {msg}")
        
        # Tolère jusqu'à 10% d'invalidités (mais pas plus)
        if invalid_rules and len(invalid_rules) > len(rules) * 0.1:
            return False, valid_count, f"Trop d'invalidités : {invalid_rules[:3]}"
        
        if valid_count == 0:
            return False, 0, "Aucune règle valide"
        
        return True, valid_count, f"{valid_count} règles valides"
    
    # ========================================================================
    # BACKUP / RESTORE
    # ========================================================================
    
    def _backup_current(self) -> bool:
        """Crée un backup du fichier actuel."""
        if not os.path.exists(self.rules_file):
            return True
        
        try:
            shutil.copy2(self.rules_file, self.backup_file)
            logger.debug(f"💾 Backup créé : {self.backup_file}")
            return True
        except Exception as e:
            logger.error(f"❌ Backup échoué : {e}")
            return False
    
    def restore_backup(self) -> Tuple[bool, str]:
        """Restaure le backup."""
        if not os.path.exists(self.backup_file):
            return False, "Aucun backup disponible"
        
        try:
            shutil.copy2(self.backup_file, self.rules_file)
            logger.info("♻️ Backup restauré")
            return True, "Backup restauré"
        except Exception as e:
            return False, str(e)
    
    # ========================================================================
    # TÉLÉCHARGEMENT
    # ========================================================================
    
    def download_rules(self, url: Optional[str] = None) -> Tuple[bool, str]:
        """
        Télécharge et met à jour les règles.
        
        Args:
            url: URL alternative
        
        Returns:
            (succès, message)
        """
        url = url or self.rules_url
        logger.info(f"🌐 Téléchargement : {url}")
        
        temp_file = self.rules_file + ".tmp"
        
        try:
            # Télécharge
            response = requests.get(
                url,
                headers={"User-Agent": USER_AGENT},
                timeout=REQUEST_TIMEOUT,
                stream=True
            )
            response.raise_for_status()
            
            # Vérifie taille
            content_length = response.headers.get('Content-Length')
            if content_length and int(content_length) > MAX_RULES_SIZE:
                return False, f"Fichier trop volumineux ({content_length} octets)"
            
            # Écrit par blocs
            downloaded = 0
            with open(temp_file, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        downloaded += len(chunk)
                        if downloaded > MAX_RULES_SIZE:
                            f.close()
                            os.remove(temp_file)
                            return False, "Fichier trop gros"
                        f.write(chunk)
            
            logger.info(f"📥 Téléchargé : {downloaded} octets")
            
            # Lit et valide
            try:
                with open(temp_file, 'r', encoding='utf-8') as f:
                    content = f.read()
            except UnicodeDecodeError:
                os.remove(temp_file)
                return False, "Encodage invalide (UTF-8 attendu)"
            
            valid, count, msg = self._validate_rules_content(content)
            if not valid:
                os.remove(temp_file)
                return False, f"Validation échouée : {msg}"
            
            logger.info(f"✅ Validation OK : {msg}")
            
            # Backup
            if not self._backup_current():
                os.remove(temp_file)
                return False, "Backup impossible"
            
            # Remplacement atomique
            os.replace(temp_file, self.rules_file)
            
            # Métadonnées
            meta = {
                "version": datetime.now().strftime("%Y.%m.%d.%H%M%S"),
                "last_updated": datetime.now().isoformat(),
                "rules_count": count,
                "source_url": url
            }
            self._save_local_meta(meta)
            
            logger.info(f"✅ Mise à jour réussie : {count} règles")
            return True, f"Mise à jour réussie ({count} règles)"
            
        except requests.exceptions.Timeout:
            return False, "Timeout de connexion"
        except requests.exceptions.ConnectionError:
            return False, "Impossible de se connecter"
        except requests.exceptions.HTTPError as e:
            return False, f"Erreur HTTP : {e.response.status_code}"
        except Exception as e:
            logger.error(f"❌ Erreur de mise à jour : {e}")
            return False, str(e)
        finally:
            if os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except OSError:
                    pass
    
    def update_from_local_file(self, local_file: str) -> Tuple[bool, str]:
        """
        Met à jour depuis un fichier local.
        
        Args:
            local_file: Chemin du fichier source
        
        Returns:
            (succès, message)
        """
        logger.info(f"📂 Mise à jour locale : {local_file}")
        
        if not os.path.exists(local_file):
            return False, "Fichier source introuvable"
        
        try:
            with open(local_file, 'r', encoding='utf-8') as f:
                content = f.read()
            
            valid, count, msg = self._validate_rules_content(content)
            if not valid:
                return False, f"Validation échouée : {msg}"
            
            if not self._backup_current():
                return False, "Backup impossible"
            
            shutil.copy2(local_file, self.rules_file)
            
            meta = {
                "version": datetime.now().strftime("%Y.%m.%d.%H%M%S"),
                "last_updated": datetime.now().isoformat(),
                "rules_count": count,
                "source_url": f"file://{os.path.abspath(local_file)}"
            }
            self._save_local_meta(meta)
            
            return True, f"Mise à jour locale réussie ({count} règles)"
            
        except Exception as e:
            return False, str(e)
    
    def get_local_version(self) -> dict:
        """Retourne les métadonnées locales."""
        return self._load_local_meta()
    
    def is_update_available(self) -> bool:
        """
        Vérifie si une mise à jour est disponible.
        """
        local = self.get_local_version()
        
        # Essaie de récupérer la version distante
        try:
            meta_url = self.rules_url + ".meta.json"
            response = requests.get(
                meta_url,
                headers={"User-Agent": USER_AGENT},
                timeout=10
            )
            if response.status_code == 200:
                remote = response.json()
                return remote.get("version", "0.0.0") > local.get("version", "0.0.0")
        except Exception:
            pass
        
        # Pas de métadonnées distantes : suppose qu'une MAJ peut exister
        return True


# ============================================================================
# TEST
# ============================================================================

def test_rules_updater():
    """Test du gestionnaire de mise à jour des règles."""
    print("\n" + "="*60)
    print("🧪 TEST DU RULES UPDATER")
    print("="*60 + "\n")
    
    # Fichiers de test
    test_rules = "data/test_rules.json"
    test_meta = "data/test_rules_meta.json"
    
    import mageni_core.updater.rules_updater as mod
    mod.RULES_META = test_meta
    
    updater = RulesUpdater(
        rules_url="https://invalid.example.com/rules.json",
        rules_file=test_rules
    )
    
    # Test 1 : Version locale
    print("🧪 Test 1 : Version locale")
    version = updater.get_local_version()
    print(f"   Version : {version.get('version')}")
    print(f"   Règles : {version.get('rules_count')}\n")
    
    # Test 2 : Validation règle valide
    print("🧪 Test 2 : Validation règle valide")
    valid_rule = {
        "id": "H999",
        "name": "Test",
        "severity": "HIGH",
        "conditions": {
            "type": "filename_pattern",
            "patterns": ["\\.exe$"]
        }
    }
    ok, msg = updater._validate_rule(valid_rule)
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test 3 : Validation règle invalide (regex incorrecte)
    print("🧪 Test 3 : Validation règle invalide (regex)")
    invalid_rule = {
        "id": "H998",
        "severity": "HIGH",
        "conditions": {
            "type": "filename_pattern",
            "patterns": ["[invalid(regex"]
        }
    }
    ok, msg = updater._validate_rule(invalid_rule)
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test 4 : Validation règle sans ID
    print("🧪 Test 4 : Règle sans ID")
    no_id_rule = {
        "severity": "HIGH",
        "conditions": {"type": "size_check"}
    }
    ok, msg = updater._validate_rule(no_id_rule)
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test 5 : Validation contenu JSON
    print("🧪 Test 5 : Validation contenu complet")
    valid_content = json.dumps({
        "version": "1.0",
        "rules": [
            {"id": "H1", "severity": "HIGH", 
             "conditions": {"type": "filename_pattern", "patterns": ["\\.exe$"]}},
            {"id": "H2", "severity": "LOW",
             "conditions": {"type": "size_check", "max_size": 1000}}
        ]
    })
    ok, count, msg = updater._validate_rules_content(valid_content)
    print(f"   Résultat : {ok} ({count} règles) - {msg}\n")
    
    # Test 6 : Validation JSON invalide
    print("🧪 Test 6 : JSON invalide")
    ok, count, msg = updater._validate_rules_content("{invalid json")
    print(f"   Résultat : {ok} - {msg}\n")
    
    # Test 7 : Mise à jour depuis fichier local
    print("🧪 Test 7 : Mise à jour locale")
    source_file = "data/test_source_rules.json"
    with open(source_file, 'w', encoding='utf-8') as f:
        json.dump({
            "version": "2.0",
            "rules": [
                {"id": "T1", "severity": "HIGH", 
                 "conditions": {"type": "filename_pattern", "patterns": ["\\.exe$"]}}
            ]
        }, f)
    
    success, msg = updater.update_from_local_file(source_file)
    print(f"   Résultat : {success} - {msg}\n")
    
    # Test 8 : Restauration backup
    print("🧪 Test 8 : Restauration backup")
    success, msg = updater.restore_backup()
    print(f"   Résultat : {success} - {msg}\n")
    
    # Test 9 : Téléchargement (échouera)
    print("🧪 Test 9 : Téléchargement (URL invalide)")
    success, msg = updater.download_rules()
    print(f"   Résultat : {success} - {msg}\n")
    
    # Nettoyage
    for f in [test_rules, test_rules + ".backup", source_file, test_meta]:
        if os.path.exists(f):
            os.remove(f)
    
    print("="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_rules_updater()
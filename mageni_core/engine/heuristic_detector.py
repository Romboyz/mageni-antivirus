"""
Module de détection heuristique pour Mageni Antivirus.

La détection heuristique complète la détection par signatures.
Elle permet de détecter des menaces INCONNUES en se basant sur
des règles comportementales et structurelles.

Types de règles supportées :
- path_pattern : Analyse du chemin du fichier (regex)
- filename_pattern : Analyse du nom de fichier (regex)
- content_pattern : Analyse du contenu (regex)
- attribute_check : Vérification d'attributs (caché, système)
- size_check : Vérification de la taille

Notions Python utilisées :
- Module re pour les expressions régulières
- Module json pour charger les règles
- Pattern Strategy : chaque type de règle est une "stratégie"
- Analyse partielle de fichiers (premiers Ko seulement)
"""

# ============================================================================
# IMPORTS
# ============================================================================

import json
import os
import re
from typing import Dict, List, Optional, Any

from mageni_core.utils.logger import get_logger
from mageni_core.utils.file_utils import get_file_permissions, get_file_type
from mageni_core.engine.signature_detector import ThreatInfo

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Nombre de bytes à lire pour l'analyse de contenu
# On ne lit pas tout le fichier (performance + mémoire)
CONTENT_SAMPLE_SIZE = 64 * 1024  # 64 Ko

# Extensions à analyser au niveau contenu
# Analyser tous les fichiers ralentirait énormément le scan
ANALYZABLE_EXTENSIONS = {
    '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js',
    '.txt', '.log', '.ini', '.inf', '.reg', '.xml', '.html', '.htm'
}


# ============================================================================
# DÉTECTEUR HEURISTIQUE
# ============================================================================

class HeuristicDetector:
    """
    Détecteur de menaces par règles heuristiques.
    
    Cette classe :
    1. Charge un ensemble de règles depuis un fichier JSON
    2. Compile les expressions régulières pour la performance
    3. Applique chaque règle à un fichier donné
    4. Retourne les menaces détectées
    
    ARCHITECTURE :
    Chaque règle a un "type" qui détermine comment elle est évaluée.
    C'est un pattern Strategy : la logique varie selon le type.
    """
    
    def __init__(self):
        """Initialise le détecteur avec des structures vides."""
        # Liste des règles chargées (dicts)
        self._rules: List[Dict[str, Any]] = []
        
        # Cache des regex compilées (pour la performance)
        # Compiler une regex est coûteux, on le fait une seule fois
        self._compiled_patterns: Dict[str, List[re.Pattern]] = {}
        
        self._is_loaded = False
        self._total_rules = 0
    
    @property
    def is_loaded(self) -> bool:
        """Vérifie si les règles sont chargées."""
        return self._is_loaded
    
    @property
    def total_rules(self) -> int:
        """Retourne le nombre de règles chargées."""
        return self._total_rules
    
    def load_rules(self, rules_file: str = None) -> bool:
        if rules_file is None:
            try:
                from config import RULES_FILE
                rules_file = RULES_FILE
            except ImportError:
                rules_file = "data/rules/heuristic_rules.json"
        """
        Charge les règles depuis un fichier JSON.
        
        Args:
            rules_file: Chemin du fichier JSON de règles
        
        Returns:
            True si le chargement a réussi
        """
        logger.info(f"📂 Chargement des règles heuristiques : {rules_file}")
        
        try:
            with open(rules_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Récupère les règles
            rules = data.get('rules', [])
            
            loaded_count = 0
            for rule in rules:
                # Vérifie que la règle est activée
                if not rule.get('enabled', True):
                    logger.debug(f"⏭️ Règle désactivée : {rule.get('id')}")
                    continue
                
                # Valide la structure minimale
                if 'id' not in rule or 'conditions' not in rule:
                    logger.warning(f"⚠️ Règle invalide ignorée : {rule}")
                    continue
                
                self._rules.append(rule)
                
                # Pré-compile les regex de cette règle
                self._compile_rule_patterns(rule)
                
                loaded_count += 1
            
            self._total_rules = loaded_count
            self._is_loaded = True
            
            logger.info(f"✅ Règles chargées : {loaded_count}")
            return True
            
        except FileNotFoundError:
            logger.error(f"❌ Fichier de règles introuvable : {rules_file}")
            return False
        except json.JSONDecodeError as e:
            logger.error(f"❌ JSON invalide dans {rules_file} : {e}")
            return False
        except Exception as e:
            logger.error(f"❌ Erreur lors du chargement des règles : {e}")
            return False
    
    def _compile_rule_patterns(self, rule: Dict[str, Any]) -> None:
        """
        Pré-compile les regex d'une règle pour la performance.
        
        Compiler une regex = transformer la chaîne en objet optimisé.
        On le fait UNE fois, puis on l'utilise des MILLIERS de fois.
        
        Args:
            rule: La règle contenant les patterns à compiler
        """
        rule_id = rule.get('id', 'unknown')
        conditions = rule.get('conditions', {})
        patterns = conditions.get('patterns', [])
        
        if not patterns:
            return
        
        compiled = []
        for pattern in patterns:
            try:
                # re.compile transforme la chaîne en objet Pattern
                # re.IGNORECASE : insensible à la casse
                compiled.append(re.compile(pattern, re.IGNORECASE))
            except re.error as e:
                logger.warning(f"⚠️ Regex invalide dans règle {rule_id} : {pattern} ({e})")
        
        if compiled:
            self._compiled_patterns[rule_id] = compiled
    
    def check_file(self, filepath: str) -> List[ThreatInfo]:
        """
        Applique toutes les règles à un fichier.
        
        Args:
            filepath: Chemin du fichier à analyser
        
        Returns:
            Liste des ThreatInfo correspondant aux règles déclenchées
        """
        if not self._is_loaded:
            logger.error("❌ Règles non chargées !")
            return []
        
        threats: List[ThreatInfo] = []
        
        # Prépare les données du fichier (une seule fois)
        context = self._build_context(filepath)
        if context is None:
            return []
        
        # Applique chaque règle
        for rule in self._rules:
            try:
                if self._apply_rule(rule, context):
                    threat = self._rule_to_threat(rule, filepath)
                    threats.append(threat)
                    logger.warning(f"⚠️ Règle {rule['id']} déclenchée : {rule['name']}")
            except Exception as e:
                logger.error(f"❌ Erreur règle {rule.get('id')} sur {filepath} : {e}")
        
        return threats
    
    def _build_context(self, filepath: str) -> Optional[Dict[str, Any]]:
        """
        Prépare le contexte d'analyse pour un fichier.
        
        On lit UNE fois les informations du fichier et on les réutilise
        pour toutes les règles (performance).
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            Dictionnaire de contexte ou None si erreur
        """
        if not os.path.exists(filepath):
            return None
        
        if not os.path.isfile(filepath):
            return None
        
        try:
            context = {
                'path': os.path.abspath(filepath),
                'path_lower': os.path.abspath(filepath).lower(),
                'filename': os.path.basename(filepath),
                'filename_lower': os.path.basename(filepath).lower(),
                'extension': os.path.splitext(filepath)[1].lower(),
                'size': os.path.getsize(filepath),
                'permissions': get_file_permissions(filepath),
                'file_type': get_file_type(filepath),
                'content': None  # Sera chargé si nécessaire
            }
            return context
        except Exception as e:
            logger.debug(f"Impossible de construire le contexte pour {filepath} : {e}")
            return None
    
    def _read_content(self, filepath: str) -> Optional[str]:
        """
        Lit une partie du fichier pour analyse de contenu.
        
        On ne lit que les premiers 64 Ko, ce qui suffit pour détecter
        la majorité des patterns (headers, commandes, etc.).
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            Contenu en texte ou None
        """
        try:
            with open(filepath, 'rb') as f:
                raw = f.read(CONTENT_SAMPLE_SIZE)
            
            # Essai de décodage en texte (plusieurs encodages possibles)
            for encoding in ('utf-8', 'latin-1', 'utf-16'):
                try:
                    return raw.decode(encoding, errors='ignore')
                except Exception:
                    continue
            
            # Si rien ne marche, on ignore
            return None
            
        except (PermissionError, IOError):
            return None
    
    def _apply_rule(self, rule: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """
        Applique une règle unique au contexte.
        
        Dispatcher : selon le type de règle, appelle la bonne méthode.
        
        Args:
            rule: La règle à appliquer
            context: Le contexte du fichier
        
        Returns:
            True si la règle est déclenchée
        """
        rule_type = rule.get('conditions', {}).get('type', '')
        
        # Dispatcher vers la méthode appropriée
        if rule_type == 'path_pattern':
            return self._check_path_pattern(rule, context)
        elif rule_type == 'filename_pattern':
            return self._check_filename_pattern(rule, context)
        elif rule_type == 'content_pattern':
            return self._check_content_pattern(rule, context)
        elif rule_type == 'attribute_check':
            return self._check_attribute(rule, context)
        elif rule_type == 'size_check':
            return self._check_size(rule, context)
        else:
            logger.debug(f"Type de règle inconnu : {rule_type}")
            return False
    
    def _check_path_pattern(self, rule: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """Vérifie si le chemin correspond à un pattern."""
        conditions = rule['conditions']
        patterns = conditions.get('patterns', [])
        
        # Filtre : si la règle ne concerne qu'un type de fichier
        extensions = conditions.get('extensions')
        if extensions and context['extension'] not in extensions:
            return False
        
        # NOUVEAU : vérifie la whitelist (chemins exclus)
        whitelist = conditions.get('whitelist_paths', [])
        if whitelist:
            path_lower = context['path_lower']
            for wl in whitelist:
                if wl.lower() in path_lower:
                    logger.debug(f"⏭️ Whitelist {rule['id']} : {wl} → {context['path']}")
                    return False
        
        # Récupère les regex compilées
        compiled = self._compiled_patterns.get(rule['id'], [])
        
        for pattern in compiled:
            if pattern.search(context['path_lower']):
                return True
        
        return False
    
    def _check_filename_pattern(self, rule: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """Vérifie si le nom de fichier correspond à un pattern."""
        compiled = self._compiled_patterns.get(rule['id'], [])
        
        for pattern in compiled:
            if pattern.search(context['filename_lower']):
                return True
        
        return False
    
    def _check_content_pattern(self, rule: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """Vérifie si le contenu contient un pattern suspect."""
        # Filtre : n'analyser que certains types de fichiers
        if context['extension'] not in ANALYZABLE_EXTENSIONS:
            return False
        
        # Lit le contenu (une seule fois par fichier)
        if context['content'] is None:
            context['content'] = self._read_content(context['path'])
        
        if not context['content']:
            return False
        
        compiled = self._compiled_patterns.get(rule['id'], [])
        
        for pattern in compiled:
            if pattern.search(context['content']):
                return True
        
        return False
    
    def _check_attribute(self, rule: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """Vérifie les attributs du fichier (caché, système)."""
        conditions = rule['conditions']
        perms = context['permissions']
        
        # Vérifie le filtre d'extension
        extensions = conditions.get('extensions')
        if extensions and context['extension'] not in extensions:
            return False
        
        # Vérifie l'attribut "caché"
        if conditions.get('require_hidden') and not perms.get('is_hidden'):
            return False
        
        # Vérifie l'attribut "système"
        if conditions.get('require_system') and not perms.get('is_system'):
            return False
        
        return True
    
    def _check_size(self, rule: Dict[str, Any], context: Dict[str, Any]) -> bool:
        """Vérifie la taille du fichier."""
        conditions = rule['conditions']
        
        # Filtre d'extension
        extensions = conditions.get('extensions')
        if extensions and context['extension'] not in extensions:
            return False
        
        size = context['size']
        
        # Vérifie la taille maximale
        if 'max_size' in conditions and size > conditions['max_size']:
            return False
        
        # Vérifie la taille minimale
        if 'min_size' in conditions and size < conditions['min_size']:
            return False
        
        return True
    
    def _rule_to_threat(self, rule: Dict[str, Any], filepath: str) -> ThreatInfo:
        """
        Convertit une règle déclenchée en objet ThreatInfo.
        
        Args:
            rule: La règle déclenchée
            filepath: Chemin du fichier
        
        Returns:
            Un ThreatInfo représentant la menace
        """
        # Pour les règles heuristiques, on n'a pas de hash SHA256
        # On utilise un identifiant synthétique basé sur la règle
        synthetic_hash = f"HEURISTIC_{rule['id']}"
        
        return ThreatInfo(
            hash_value=synthetic_hash,
            malware_name=f"Heur.{rule['id']}.{rule['name']}",
            threat_level=rule.get('severity', 'MEDIUM'),
            description=rule.get('description', 'Règle heuristique déclenchée'),
            filepath=filepath
        )
    
    def get_statistics(self) -> dict:
        """Retourne les statistiques du détecteur."""
        stats = {
            'total_rules': self._total_rules,
            'is_loaded': self._is_loaded,
            'severity_breakdown': {
                'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0
            }
        }
        
        for rule in self._rules:
            severity = rule.get('severity', 'MEDIUM')
            if severity in stats['severity_breakdown']:
                stats['severity_breakdown'][severity] += 1
        
        return stats
    
    def reload_rules(self, rules_file: str = "data/rules/heuristic_rules.json") -> bool:
        """Recharge les règles (après mise à jour)."""
        logger.info("🔄 Rechargement des règles heuristiques...")
        self._rules.clear()
        self._compiled_patterns.clear()
        self._total_rules = 0
        self._is_loaded = False
        return self.load_rules(rules_file)


# ============================================================================
# TEST
# ============================================================================

def test_heuristic_detector():
    """Test du détecteur heuristique."""
    print("\n" + "="*60)
    print("🧪 TEST DU DÉTECTEUR HEURISTIQUE")
    print("="*60 + "\n")
    
    # Création du détecteur
    detector = HeuristicDetector()
    print(f"📦 Détecteur créé")
    print(f"   Règles chargées : {detector.is_loaded}\n")
    
    # Chargement
    success = detector.load_rules()
    print(f"📂 Chargement réussi : {success}")
    print(f"   Total règles : {detector.total_rules}")
    
    # Statistiques
    stats = detector.get_statistics()
    print(f"\n📊 Statistiques :")
    for severity, count in stats['severity_breakdown'].items():
        print(f"   {severity:10} : {count}")
    
    # Test 1 : Fichier avec double extension
    print("\n🧪 Test 1 : Fichier à double extension")
    test_file = "document.pdf.exe"
    with open(test_file, 'w') as f:
        f.write("test content")
    
    threats = detector.check_file(test_file)
    if threats:
        for t in threats:
            print(f"   ⚠️ {t.malware_name} [{t.threat_level}]")
    else:
        print(f"   ✅ Aucune menace")
    os.remove(test_file)
    
    # Test 2 : Fichier avec contenu PowerShell obfusqué
    print("\n🧪 Test 2 : Contenu PowerShell suspect")
    test_file = "script.txt"
    with open(test_file, 'w') as f:
        f.write('powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ==')
    
    threats = detector.check_file(test_file)
    if threats:
        for t in threats:
            print(f"   ⚠️ {t.malware_name} [{t.threat_level}]")
    else:
        print(f"   ✅ Aucune menace")
    os.remove(test_file)
    
    # Test 3 : Fichier sain
    print("\n🧪 Test 3 : Fichier sain")
    test_file = "notes.txt"
    with open(test_file, 'w') as f:
        f.write("Ceci est un fichier de notes totalement inoffensif.")
    
    threats = detector.check_file(test_file)
    if threats:
        for t in threats:
            print(f"   ⚠️ {t.malware_name} [{t.threat_level}]")
    else:
        print(f"   ✅ Aucune menace")
    os.remove(test_file)
    
    # Test 4 : Fichier nommé comme un exécutable système
    print("\n🧪 Test 4 : Faux svchost.exe")
    test_file = "svchost.exe"
    with open(test_file, 'w') as f:
        f.write("fake")
    
    threats = detector.check_file(test_file)
    if threats:
        for t in threats:
            print(f"   ⚠️ {t.malware_name} [{t.threat_level}]")
    else:
        print(f"   ✅ Aucune menace")
    os.remove(test_file)
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_heuristic_detector()
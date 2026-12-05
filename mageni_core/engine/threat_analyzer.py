"""
Module d'analyse et de consolidation des menaces pour Mageni Antivirus.

Ce module reçoit les résultats bruts des détecteurs (signatures + heuristique)
et produit une DÉCISION FINALE sur chaque fichier.

Il applique :
- Agrégation des menaces (une menace peut déclencher plusieurs détecteurs)
- Scoring pondéré selon la gravité
- Filtrage des faux positifs
- Décision : CLEAN / SUSPICIOUS / INFECTED

Notions Python utilisées :
- Dataclasses (structure de données propre)
- Enums (valeurs énumérées)
- Pattern Facade
- Agrégation de scores
"""

# ============================================================================
# IMPORTS
# ============================================================================

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Optional
from datetime import datetime

from mageni_core.utils.logger import get_logger
from mageni_core.engine.signature_detector import ThreatInfo

logger = get_logger()


# ============================================================================
# ÉNUMÉRATIONS
# ============================================================================

class Verdict(Enum):
    """
    Verdict final d'une analyse.
    
    Un Enum (énumération) est une liste de valeurs constantes nommées.
    C'est plus propre que d'utiliser des chaînes comme "clean", "suspicious", etc.
    """
    CLEAN = "CLEAN"              # Fichier sain
    SUSPICIOUS = "SUSPICIOUS"    # Suspect mais pas de preuve formelle
    INFECTED = "INFECTED"        # Menace confirmée


# ============================================================================
# POIDS DES NIVEAUX DE MENACE
# ============================================================================

# Chaque niveau de menace a un poids pour le calcul du score global
# Un fichier avec plusieurs règles LOW peut devenir SUSPICIOUS,
# mais un seul CRITICAL suffit à marquer INFECTED.

SEVERITY_WEIGHTS = {
    'CRITICAL': 100,
    'HIGH': 60,
    'MEDIUM': 30,
    'LOW': 10
}

# Seuils de décision
SCORE_THRESHOLD_SUSPICIOUS = 40   # Au-dessus : SUSPICIOUS
SCORE_THRESHOLD_INFECTED = 80     # Au-dessus : INFECTED

# Poids des sources (une signature est plus fiable qu'une règle heuristique)
SOURCE_WEIGHTS = {
    'signature': 1.5,    # Signature = très fiable
    'heuristic': 1.0     # Heuristique = moins fiable (faux positifs possibles)
}


# ============================================================================
# STRUCTURE D'ANALYSE
# ============================================================================

@dataclass
class AnalysisResult:
    """
    Résultat complet d'une analyse de fichier.
    
    @dataclass génère automatiquement __init__, __repr__, __eq__.
    C'est parfait pour les structures de données pures.
    
    Attributes:
        filepath: Chemin du fichier analysé
        verdict: Décision finale (CLEAN/SUSPICIOUS/INFECTED)
        score: Score de menace calculé (0-∞, mais normalisé à 100 max)
        threats: Liste des menaces détectées
        analysis_time: Timestamp de l'analyse
        duration_ms: Durée de l'analyse en millisecondes
    """
    filepath: str
    verdict: Verdict = Verdict.CLEAN
    score: int = 0
    threats: List[ThreatInfo] = field(default_factory=list)
    analysis_time: datetime = field(default_factory=datetime.now)
    duration_ms: float = 0.0
    
    @property
    def is_infected(self) -> bool:
        """Vérifie si le fichier est infecté."""
        return self.verdict == Verdict.INFECTED
    
    @property
    def is_suspicious(self) -> bool:
        """Vérifie si le fichier est suspect."""
        return self.verdict == Verdict.SUSPICIOUS
    
    @property
    def is_clean(self) -> bool:
        """Vérifie si le fichier est sain."""
        return self.verdict == Verdict.CLEAN
    
    @property
    def threat_count(self) -> int:
        """Nombre de menaces détectées."""
        return len(self.threats)
    
    def get_highest_severity(self) -> str:
        """Retourne le niveau de menace le plus élevé."""
        if not self.threats:
            return "CLEAN"
        
        severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        for severity in severity_order:
            for threat in self.threats:
                if threat.threat_level == severity:
                    return severity
        return "CLEAN"
    
    def to_dict(self) -> dict:
        """Convertit le résultat en dictionnaire (pour sérialisation)."""
        return {
            'filepath': self.filepath,
            'verdict': self.verdict.value,
            'score': self.score,
            'highest_severity': self.get_highest_severity(),
            'threat_count': self.threat_count,
            'threats': [t.to_dict() for t in self.threats],
            'analysis_time': self.analysis_time.isoformat(),
            'duration_ms': self.duration_ms
        }


# ============================================================================
# ANALYSEUR DE MENACES
# ============================================================================

class ThreatAnalyzer:
    """
    Analyseur de menaces qui consolide les résultats des détecteurs.
    
    RÔLE :
    - Prend les ThreatInfo bruts des détecteurs
    - Filtre les faux positifs évidents
    - Calcule un score pondéré
    - Décide du verdict final
    """
    
    def __init__(self):
        """Initialise l'analyseur."""
        # Statistiques globales
        self._total_analyzed = 0
        self._total_infected = 0
        self._total_suspicious = 0
        self._total_clean = 0
    
    def analyze(self, filepath: str, signature_threats: List[ThreatInfo],
                heuristic_threats: List[ThreatInfo]) -> AnalysisResult:
        """
        Analyse complète d'un fichier à partir des menaces détectées.
        
        Args:
            filepath: Chemin du fichier analysé
            signature_threats: Menaces détectées par signatures
            heuristic_threats: Menaces détectées par heuristique
        
        Returns:
            AnalysisResult avec verdict, score et menaces
        """
        start_time = datetime.now()
        
        # 1. Rassemble toutes les menaces avec leur source
        all_threats = self._collect_threats(signature_threats, heuristic_threats)
        
        # 2. Calcule le score pondéré
        score = self._calculate_score(all_threats)
        
        # 3. Filtre les faux positifs
        filtered_threats = self._filter_false_positives(all_threats, score)
        
        # 4. Recalcule le score après filtrage
        final_score = self._calculate_score(filtered_threats)
        
        # 5. Détermine le verdict
        verdict = self._determine_verdict(final_score, signature_threats)
        
        # 6. Construit le résultat
        duration = (datetime.now() - start_time).total_seconds() * 1000
        
        result = AnalysisResult(
            filepath=filepath,
            verdict=verdict,
            score=min(final_score, 100),  # Plafonne à 100
            threats=[t[0] for t in filtered_threats],  # Extrait juste les ThreatInfo
            analysis_time=start_time,
            duration_ms=duration
        )
        
        # 7. Met à jour les statistiques
        self._update_statistics(verdict)
        
        # 8. Log la décision
        self._log_result(result)
        
        return result
    
    def _collect_threats(self, signature_threats: List[ThreatInfo],
                         heuristic_threats: List[ThreatInfo]) -> List[tuple]:
        """
        Rassemble toutes les menaces avec leur source.
        
        Returns:
            Liste de tuples (ThreatInfo, source)
        """
        collected = []
        
        # Menaces de signatures (source la plus fiable)
        for threat in signature_threats:
            collected.append((threat, 'signature'))
        
        # Menaces heuristiques
        for threat in heuristic_threats:
            collected.append((threat, 'heuristic'))
        
        return collected
    
    def _calculate_score(self, threats: List[tuple]) -> int:
        """
        Calcule un score pondéré à partir des menaces.
        
        Formule :
        score = Σ (poids_gravité × poids_source)
        
        Mais on ne SOMME PAS naïvement : on utilise une décroissance
        pour éviter qu'un fichier avec 10 règles LOW devienne CRITICAL.
        
        Args:
            threats: Liste de tuples (ThreatInfo, source)
        
        Returns:
            Score total (0-∞)
        """
        if not threats:
            return 0
        
        # Trie les menaces par poids décroissant
        sorted_threats = sorted(
            threats,
            key=lambda t: SEVERITY_WEIGHTS.get(t[0].threat_level, 10),
            reverse=True
        )
        
        # Calcul avec décroissance : la 1ère compte à 100%, la 2ème à 50%, etc.
        total = 0.0
        for i, (threat, source) in enumerate(sorted_threats):
            base_weight = SEVERITY_WEIGHTS.get(threat.threat_level, 10)
            source_weight = SOURCE_WEIGHTS.get(source, 1.0)
            decay = 1.0 / (i + 1)  # 1, 0.5, 0.33, 0.25...
            
            total += base_weight * source_weight * decay
        
        return int(total)
    
    def _filter_false_positives(self, threats: List[tuple], 
                                 score: int) -> List[tuple]:
        """
        Filtre les faux positifs évidents.
        
        Règles de filtrage :
        - Si une SEULE règle heuristique MEDIUM/LOW est déclenchée
          ET qu'il n'y a PAS de signature => probablement faux positif
        - Si le score total est faible (< seuil suspicious), on filtre
        """
        if not threats:
            return []
        
        # Sépare signatures et heuristiques
        signatures = [t for t in threats if t[1] == 'signature']
        heuristics = [t for t in threats if t[1] == 'heuristic']
        
        # RÈGLE 1 : Si on a une signature, c'est confirmé. Garde tout.
        if signatures:
            return threats
        
        # RÈGLE 2 : Filtre les heuristiques LOW/MEDIUM uniques
        if len(heuristics) == 1:
            threat, _ = heuristics[0]
            if threat.threat_level in ('LOW', 'MEDIUM'):
                logger.debug(f"🚫 Faux positif filtré : {threat.malware_name}")
                return []
        
        # RÈGLE 3 : Filtre les heuristiques qui ne dépassent pas le seuil
        if score < SCORE_THRESHOLD_SUSPICIOUS and not signatures:
            # Vérifie s'il y a au moins une règle HIGH ou CRITICAL
            has_serious = any(
                t[0].threat_level in ('HIGH', 'CRITICAL') 
                for t in heuristics
            )
            if not has_serious:
                logger.debug(f"🚫 Menaces sous le seuil, filtrées (score={score})")
                return []
        
        return threats
    
    def _determine_verdict(self, score: int, 
                            signature_threats: List[ThreatInfo]) -> Verdict:
        """
        Détermine le verdict final basé sur le score et les signatures.
        
        RÈGLES :
        - Signature détectée => INFECTED (toujours)
        - Score >= 80 => INFECTED
        - Score >= 40 => SUSPICIOUS
        - Sinon => CLEAN
        """
        # Une signature est une preuve formelle
        if signature_threats:
            return Verdict.INFECTED
        
        if score >= SCORE_THRESHOLD_INFECTED:
            return Verdict.INFECTED
        elif score >= SCORE_THRESHOLD_SUSPICIOUS:
            return Verdict.SUSPICIOUS
        else:
            return Verdict.CLEAN
    
    def _update_statistics(self, verdict: Verdict) -> None:
        """Met à jour les statistiques globales."""
        self._total_analyzed += 1
        
        if verdict == Verdict.INFECTED:
            self._total_infected += 1
        elif verdict == Verdict.SUSPICIOUS:
            self._total_suspicious += 1
        else:
            self._total_clean += 1
    
    def _log_result(self, result: AnalysisResult) -> None:
        """Log le résultat de l'analyse."""
        if result.verdict == Verdict.INFECTED:
            logger.warning(
                f"🚨 INFECTÉ : {result.filepath} "
                f"(score={result.score}, menaces={result.threat_count})"
            )
        elif result.verdict == Verdict.SUSPICIOUS:
            logger.info(
                f"⚠️ SUSPECT : {result.filepath} "
                f"(score={result.score}, menaces={result.threat_count})"
            )
        else:
            logger.debug(f"✅ SAIN : {result.filepath}")
    
    def get_statistics(self) -> dict:
        """Retourne les statistiques globales."""
        return {
            'total_analyzed': self._total_analyzed,
            'total_infected': self._total_infected,
            'total_suspicious': self._total_suspicious,
            'total_clean': self._total_clean
        }
    
    def reset_statistics(self) -> None:
        """Remet à zéro les statistiques."""
        self._total_analyzed = 0
        self._total_infected = 0
        self._total_suspicious = 0
        self._total_clean = 0


# ============================================================================
# TEST
# ============================================================================

def test_threat_analyzer():
    """Test de l'analyseur de menaces."""
    print("\n" + "="*60)
    print("🧪 TEST DE L'ANALYSEUR DE MENACES")
    print("="*60 + "\n")
    
    from mageni_core.engine.signature_detector import SignatureDetector
    from mageni_core.engine.heuristic_detector import HeuristicDetector
    
    # Initialise les détecteurs
    sig_detector = SignatureDetector()
    sig_detector.load_signatures()
    
    heur_detector = HeuristicDetector()
    heur_detector.load_rules()
    
    # Initialise l'analyseur
    analyzer = ThreatAnalyzer()
    
    # ---- Test 1 : Fichier sain avec un seul faux positif heuristique ----
    print("🧪 Test 1 : Fichier sain (faux positif à filtrer)")
    test_file = "notes_inoffensives.txt"
    with open(test_file, 'w') as f:
        f.write("Mes notes de cours.")
    
    sig_threats = []
    heur_threats = heur_detector.check_file(test_file)
    
    result = analyzer.analyze(test_file, sig_threats, heur_threats)
    print(f"   Verdict : {result.verdict.value}")
    print(f"   Score : {result.score}")
    print(f"   Menaces finales : {result.threat_count}\n")
    import os
    os.remove(test_file)
    
    # ---- Test 2 : Fichier avec plusieurs règles HIGH ----
    print("🧪 Test 2 : Fichier suspect (double extension)")
    test_file = "photo.jpg.exe"
    with open(test_file, 'w') as f:
        f.write("fake")
    
    sig_threats = []
    heur_threats = heur_detector.check_file(test_file)
    
    result = analyzer.analyze(test_file, sig_threats, heur_threats)
    print(f"   Verdict : {result.verdict.value}")
    print(f"   Score : {result.score}")
    print(f"   Sévérité max : {result.get_highest_severity()}")
    print(f"   Menaces finales : {result.threat_count}\n")
    os.remove(test_file)
    
    # ---- Test 3 : Fichier avec signature (menace confirmée) ----
    print("🧪 Test 3 : Fichier avec signature connue")
    
    # Crée une fausse signature pour un fichier de test
    test_file = "faux_malware.txt"
    with open(test_file, 'w') as f:
        f.write("fake")
    
    from mageni_core.utils.hash_utils import calculate_file_hash
    file_hash = calculate_file_hash(test_file, 'sha256')
    
    # Crée une ThreatInfo manuellement (simule une signature)
    fake_threat = ThreatInfo(
        hash_value=file_hash,
        malware_name="Test.Malware",
        threat_level="HIGH",
        description="Signature de test",
        filepath=test_file
    )
    
    result = analyzer.analyze(test_file, [fake_threat], [])
    print(f"   Verdict : {result.verdict.value}")
    print(f"   Score : {result.score}")
    print(f"   Menaces : {result.threat_count}")
    for t in result.threats:
        print(f"      - {t.malware_name} [{t.threat_level}]")
    os.remove(test_file)
    
    # Statistiques finales
    print("\n📊 Statistiques globales :")
    stats = analyzer.get_statistics()
    for key, value in stats.items():
        print(f"   {key:20} : {value}")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_threat_analyzer()
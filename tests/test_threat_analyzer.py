"""Tests pour l'analyseur de menaces."""

import pytest
from mageni_core.engine.threat_analyzer import (
    ThreatAnalyzer, Verdict, AnalysisResult
)
from mageni_core.engine.signature_detector import ThreatInfo


def make_threat(level: str = "HIGH", name: str = "Test") -> ThreatInfo:
    """Helper pour créer une menace."""
    return ThreatInfo("a" * 64, name, level, "desc", "/path")


class TestThreatAnalyzer:
    """Tests de l'analyseur."""
    
    @pytest.fixture
    def analyzer(self):
        return ThreatAnalyzer()
    
    def test_clean(self, analyzer):
        """Aucune menace -> CLEAN."""
        result = analyzer.analyze("/file", [], [])
        assert result.verdict == Verdict.CLEAN
        assert result.score == 0
        assert result.threat_count == 0
    
    def test_signature_alone(self, analyzer):
        """Signature -> INFECTED."""
        sig = [make_threat("HIGH")]
        result = analyzer.analyze("/file", sig, [])
        assert result.verdict == Verdict.INFECTED
        assert result.threat_count == 1
    
    def test_single_low_heuristic_filtered(self, analyzer):
        """Une seule règle LOW heuristique -> filtrée."""
        heur = [make_threat("LOW", "Heur.H001.Test")]
        result = analyzer.analyze("/file", [], heur)
        # Faux positif filtré
        assert result.verdict == Verdict.CLEAN
    
    def test_single_medium_heuristic_filtered(self, analyzer):
        """Une seule règle MEDIUM heuristique -> filtrée."""
        heur = [make_threat("MEDIUM", "Heur.H002")]
        result = analyzer.analyze("/file", [], heur)
        assert result.verdict == Verdict.CLEAN
    
    def test_critical_heuristic_kept(self, analyzer):
        """Une règle CRITICAL -> INFECTED."""
        heur = [make_threat("CRITICAL", "Heur.H003")]
        result = analyzer.analyze("/file", [], heur)
        assert result.verdict == Verdict.INFECTED
    
    def test_multiple_medium_becomes_suspicious(self, analyzer):
        """Plusieurs MEDIUM -> SUSPICIOUS ou mieux."""
        heur = [
            make_threat("MEDIUM", "H1"),
            make_threat("MEDIUM", "H2"),
            make_threat("MEDIUM", "H3"),
        ]
        result = analyzer.analyze("/file", [], heur)
        assert result.verdict in (Verdict.SUSPICIOUS, Verdict.INFECTED)


class TestAnalysisResult:
    """Tests de la structure AnalysisResult."""
    
    def test_clean_result(self):
        r = AnalysisResult(filepath="/file")
        assert r.is_clean is True
        assert r.is_infected is False
        assert r.threat_count == 0
    
    def test_infected_result(self):
        r = AnalysisResult(
            filepath="/file",
            verdict=Verdict.INFECTED,
            threats=[make_threat()]
        )
        assert r.is_infected is True
        assert r.threat_count == 1
        assert r.get_highest_severity() == "HIGH"
    
    def test_to_dict(self):
        r = AnalysisResult(
            filepath="/file",
            verdict=Verdict.INFECTED,
            score=90,
            threats=[make_threat()]
        )
        d = r.to_dict()
        assert d['verdict'] == "INFECTED"
        assert d['score'] == 90
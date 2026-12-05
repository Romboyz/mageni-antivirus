"""
Module de gestion de l'historique pour Mageni Antivirus.

Fournit une interface haut niveau pour :
- Consulter l'historique des scans
- Générer des rapports
- Calculer des statistiques
- Nettoyer les anciennes données

Notions utilisées :
- Agrégation de données
- Formatage de rapports
- Calculs statistiques
"""

from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any

from mageni_core.utils.logger import get_logger
from mageni_core.management.database import Database

logger = get_logger()


# ============================================================================
# GESTIONNAIRE D'HISTORIQUE
# ============================================================================

class HistoryManager:
    """
    Gestionnaire de l'historique des analyses.
    
    Fournit une API haut niveau pour :
    - Consulter l'historique
    - Générer des rapports
    - Obtenir des statistiques
    - Nettoyer les données anciennes
    """
    
    def __init__(self, database: Optional[Database] = None):
        """
        Initialise le gestionnaire.
        
        Args:
            database: Instance de Database (créée si None)
        """
        self.db = database or Database()
    
    # ========================================================================
    # CONSULTATION
    # ========================================================================
    
    def get_last_scan(self) -> Optional[Dict[str, Any]]:
        """Retourne les infos du dernier scan."""
        scans = self.db.get_recent_scans(limit=1)
        return scans[0] if scans else None
    
    def get_scans(self, limit: int = 50) -> List[Dict]:
        """Retourne les N derniers scans."""
        return self.db.get_recent_scans(limit=limit)
    
    def get_scan_details(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """
        Retourne les détails complets d'un scan (avec ses menaces).
        """
        scan = self.db.get_scan(scan_id)
        if not scan:
            return None
        
        threats = self.db.get_threats(scan_id=scan_id)
        scan["threats"] = threats
        return scan
    
    def get_threats(self, scan_id: Optional[int] = None,
                     limit: int = 100) -> List[Dict]:
        """Retourne les menaces détectées."""
        return self.db.get_threats(scan_id=scan_id, limit=limit)
    
    # ========================================================================
    # STATISTIQUES
    # ========================================================================
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Statistiques globales enrichies.
        """
        base_stats = self.db.get_statistics()
        
        # Calcule des statistiques supplémentaires
        scans = self.db.get_recent_scans(limit=1000)
        
        # Scan avec le plus de menaces
        max_threats_scan = max(scans, key=lambda s: s.get("threats_found", 0), 
                                default=None)
        
        # Durée moyenne
        durations = [s.get("duration_seconds", 0) for s in scans 
                     if s.get("duration_seconds")]
        avg_duration = sum(durations) / len(durations) if durations else 0
        
        # Fichiers totaux scannés
        total_files = sum(s.get("files_scanned", 0) for s in scans)
        
        return {
            **base_stats,
            "total_files_scanned": total_files,
            "average_scan_duration": round(avg_duration, 2),
            "most_dangerous_scan": max_threats_scan,
        }
    
    def get_statistics_period(self, days: int = 30) -> Dict[str, Any]:
        """
        Statistiques sur une période.
        
        Args:
            days: Nombre de jours à analyser
        """
        since = datetime.now() - timedelta(days=days)
        scans = self.db.get_scan_history(since=since)
        
        total_threats = sum(s.get("threats_found", 0) for s in scans)
        total_files = sum(s.get("files_scanned", 0) for s in scans)
        
        return {
            "period_days": days,
            "scans_count": len(scans),
            "total_threats": total_threats,
            "total_files": total_files,
            "since": since.isoformat()
        }
    
    # ========================================================================
    # RAPPORTS
    # ========================================================================
    
    def generate_report(self, scan_id: int) -> str:
        """
        Génère un rapport texte pour un scan.
        
        Args:
            scan_id: ID du scan
        
        Returns:
            Rapport formaté
        """
        scan = self.get_scan_details(scan_id)
        if not scan:
            return f"❌ Scan #{scan_id} introuvable"
        
        lines = []
        lines.append("=" * 60)
        lines.append(f"📋 RAPPORT DE SCAN #{scan_id}")
        lines.append("=" * 60)
        lines.append("")
        
        # Informations générales
        lines.append(f"🔍 Type          : {scan['scan_type']}")
        lines.append(f"🎯 Cible         : {scan.get('target', 'N/A')}")
        lines.append(f"📅 Démarré       : {scan['started_at']}")
        
        if scan.get("finished_at"):
            lines.append(f"✅ Terminé       : {scan['finished_at']}")
            lines.append(f"⏱️  Durée         : {scan['duration_seconds']:.2f}s")
        
        lines.append(f"📊 Statut        : {scan['status']}")
        lines.append("")
        
        # Statistiques
        lines.append("📈 STATISTIQUES")
        lines.append("-" * 40)
        lines.append(f"   Fichiers scannés : {scan.get('files_scanned', 0)}")
        lines.append(f"   Menaces trouvées : {scan.get('threats_found', 0)}")
        lines.append("")
        
        # Menaces détectées
        threats = scan.get("threats", [])
        if threats:
            lines.append(f"🚨 MENACES DÉTECTÉES ({len(threats)})")
            lines.append("-" * 40)
            for i, threat in enumerate(threats, 1):
                lines.append(f"\n   [{i}] {threat['malware_name']}")
                lines.append(f"       Fichier  : {threat['filepath']}")
                lines.append(f"       Niveau   : {threat['threat_level']}")
                lines.append(f"       Action   : {threat.get('action_taken', 'N/A')}")
                if threat.get("description"):
                    lines.append(f"       Détails  : {threat['description']}")
        else:
            lines.append("✅ Aucune menace détectée")
        
        lines.append("")
        lines.append("=" * 60)
        
        return "\n".join(lines)
    
    def generate_global_report(self) -> str:
        """Génère un rapport global de toutes les analyses."""
        stats = self.get_statistics()
        
        lines = []
        lines.append("=" * 60)
        lines.append("📊 RAPPORT GLOBAL MAGENI ANTIVIRUS")
        lines.append("=" * 60)
        lines.append("")
        lines.append(f"📅 Généré le : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        
        # Vue d'ensemble
        lines.append("🔍 VUE D'ENSEMBLE")
        lines.append("-" * 40)
        lines.append(f"   Total scans         : {stats['total_scans']}")
        lines.append(f"   Fichiers scannés    : {stats['total_files_scanned']}")
        lines.append(f"   Menaces détectées   : {stats['total_threats']}")
        lines.append(f"   Fichiers en quarantaine : {stats['total_quarantine']}")
        lines.append(f"   Durée moyenne scan  : {stats['average_scan_duration']}s")
        lines.append("")
        
        # Menaces par niveau
        by_level = stats.get("threats_by_level", {})
        if by_level:
            lines.append("🚨 MENACES PAR NIVEAU")
            lines.append("-" * 40)
            for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                count = by_level.get(level, 0)
                if count > 0:
                    lines.append(f"   {level:10} : {count}")
            lines.append("")
        
        # Derniers scans
        recent = self.get_scans(limit=5)
        if recent:
            lines.append("📋 DERNIERS SCANS")
            lines.append("-" * 40)
            for s in recent:
                status_icon = "✅" if s["status"] == "COMPLETED" else "⏳"
                lines.append(
                    f"   {status_icon} #{s['id']} "
                    f"({s['scan_type']:7}) "
                    f"{(s.get('duration_seconds') or 0):.1f}s "
                    f"- {s.get('threats_found', 0)} menaces"
                )
        
        lines.append("")
        lines.append("=" * 60)
        
        return "\n".join(lines)
    
    # ========================================================================
    # MAINTENANCE
    # ========================================================================
    
    def cleanup_old_data(self, keep_days: int = 30) -> int:
        """
        Nettoie les données plus anciennes que N jours.
        
        Args:
            keep_days: Nombre de jours à conserver
        
        Returns:
            Nombre d'entrées supprimées
        """
        logger.info(f"🧹 Nettoyage des données > {keep_days} jours")
        deleted = self.db.clear_history(keep_last_days=keep_days)
        return deleted


# ============================================================================
# TEST
# ============================================================================

def test_history_manager():
    """Test du gestionnaire d'historique."""
    print("\n" + "="*60)
    print("🧪 TEST DU GESTIONNAIRE D'HISTORIQUE")
    print("="*60 + "\n")
    
    # Utilise une DB de test
    db = Database("data/test_history.db")
    manager = HistoryManager(db)
    
    # Crée des données de test
    print("📝 Création de données de test...")
    for i in range(3):
        scan_id = db.start_scan("QUICK", f"C:\\Test{i}")
        if i == 0:
            db.add_threat(scan_id, "C:\\malware.exe", "Trojan.Test", "HIGH",
                          "Trojan test", "abc123", "QUARANTINED")
        elif i == 1:
            db.add_threat(scan_id, "C:\\adware.exe", "Adware.Test", "LOW",
                          "Adware test", "def456", "IGNORED")
            db.add_threat(scan_id, "C:\\spy.exe", "Spyware.Test", "MEDIUM",
                          "Spyware test", "ghi789", "QUARANTINED")
        
        db.finish_scan(scan_id, files_scanned=100 * (i+1), 
                       threats_found=i)
    
    print("   ✅ 3 scans créés\n")
    
    # Test 1 : Dernier scan
    print("🧪 Test 1 : Dernier scan")
    last = manager.get_last_scan()
    if last:
        print(f"   Scan #{last['id']} - {last['scan_type']} - {last['status']}\n")
    
    # Test 2 : Statistiques
    print("🧪 Test 2 : Statistiques globales")
    stats = manager.get_statistics()
    for k in ["total_scans", "total_threats", "total_files_scanned",
              "average_scan_duration"]:
        print(f"   {k:25} : {stats.get(k)}")
    print()
    
    # Test 3 : Rapport de scan
    print("🧪 Test 3 : Rapport d'un scan")
    scan_with_threats = None
    for s in manager.get_scans():
        if s.get("threats_found", 0) > 0:
            scan_with_threats = s["id"]
            break
    
    if scan_with_threats:
        report = manager.generate_report(scan_with_threats)
        print(report[:600] + "...\n")
    
    # Test 4 : Rapport global
    print("🧪 Test 4 : Rapport global")
    global_report = manager.generate_global_report()
    print(global_report)
    
    # Nettoyage
    if os.path.exists("data/test_history.db"):
        os.remove("data/test_history.db")
        print(f"🗑️  DB de test supprimée")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    import os
    test_history_manager()
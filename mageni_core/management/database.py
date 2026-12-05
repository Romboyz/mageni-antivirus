"""
Module de base de données pour Mageni Antivirus.

Utilise SQLite3 (inclus dans Python, pas de serveur à installer).
Stocke :
- Historique des scans
- Menaces détectées
- Fichiers en quarantaine (miroir)
- Configuration (settings)

Notions utilisées :
- sqlite3 (module standard)
- Pattern Repository
- Context managers (with)
- Requêtes paramétrées (protection injection SQL)
- Transactions
"""

import sqlite3
import os
from datetime import datetime
from typing import List, Optional, Dict, Any
from contextlib import contextmanager

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

try:
    from config import DATABASE_FILE as DEFAULT_DB_PATH
except ImportError:
    DEFAULT_DB_PATH = "data/mageni.db"

# Version du schéma (pour migrations futures)
SCHEMA_VERSION = 1


# ============================================================================
# SCHÉMA DE LA BASE
# ============================================================================

SCHEMA_SQL = """
-- Table : scans
-- Historique de chaque analyse effectuée
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type TEXT NOT NULL,              -- QUICK, FULL, CUSTOM
    target TEXT,                          -- Chemin ciblé
    started_at TIMESTAMP NOT NULL,
    finished_at TIMESTAMP,
    duration_seconds REAL,
    files_scanned INTEGER DEFAULT 0,
    threats_found INTEGER DEFAULT 0,
    status TEXT DEFAULT 'RUNNING'         -- RUNNING, COMPLETED, FAILED
);

-- Table : threats
-- Menaces détectées lors des scans
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    filepath TEXT NOT NULL,
    malware_name TEXT NOT NULL,
    threat_level TEXT NOT NULL,           -- CRITICAL, HIGH, MEDIUM, LOW
    description TEXT,
    file_hash TEXT,
    detected_at TIMESTAMP NOT NULL,
    action_taken TEXT,                    -- QUARANTINED, DELETED, IGNORED
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

-- Table : quarantine
-- Miroir des fichiers en quarantaine (source de vérité : index.json)
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    quarantine_id TEXT UNIQUE NOT NULL,
    original_path TEXT NOT NULL,
    original_name TEXT NOT NULL,
    original_size INTEGER,
    original_hash TEXT,
    threat_name TEXT,
    threat_level TEXT,
    quarantined_at TIMESTAMP NOT NULL,
    restored BOOLEAN DEFAULT 0,
    restored_at TIMESTAMP
);

-- Table : alerts
-- Alertes temps réel et comportementales
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,          -- SUSPICIOUS_PATH, HIGH_CPU, REALTIME_THREAT...
    severity TEXT NOT NULL,            -- CRITICAL, HIGH, MEDIUM, LOW
    source TEXT NOT NULL,              -- 'realtime' ou 'behavior'
    target TEXT,                       -- Fichier ou processus concerné
    pid INTEGER,                       -- PID (si processus)
    description TEXT,
    detected_at TIMESTAMP NOT NULL,
    acknowledged BOOLEAN DEFAULT 0     -- Vue par l'utilisateur
);

CREATE INDEX IF NOT EXISTS idx_alerts_date ON alerts(detected_at);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(source);

-- Table : settings
-- Configuration et préférences
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_at TIMESTAMP
);

-- Index pour performances
CREATE INDEX IF NOT EXISTS idx_threats_scan ON threats(scan_id);
CREATE INDEX IF NOT EXISTS idx_threats_level ON threats(threat_level);
CREATE INDEX IF NOT EXISTS idx_scans_date ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_quarantine_id ON quarantine(quarantine_id);
"""



# ============================================================================
# GESTIONNAIRE DE BASE DE DONNÉES
# ============================================================================

class Database:
    """
    Gestionnaire central de la base de données SQLite.
    
    Responsabilités :
    - Créer et migrer le schéma
    - Fournir des méthodes CRUD pour chaque table
    - Gérer les connexions et transactions
    """
    
    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        """
        Initialise la connexion à la base de données.
        
        Args:
            db_path: Chemin du fichier SQLite
        """
        self.db_path = db_path
        
        # Crée le dossier parent si nécessaire
        db_dir = os.path.dirname(db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
        
        # Initialise le schéma
        self._init_schema()
        
        logger.info(f"💾 Base de données initialisée : {db_path}")
    
    @contextmanager
    def _get_connection(self):
        """
        Context manager pour les connexions.
        
        Gère automatiquement :
        - Ouverture de la connexion
        - Commit en cas de succès
        - Rollback en cas d'erreur
        - Fermeture
        
        Usage:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(...)
        """
        conn = sqlite3.connect(self.db_path)
        # Retourne les résultats comme des dictionnaires
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            logger.error(f"❌ Transaction échouée : {e}")
            raise
        finally:
            conn.close()
    
    def _init_schema(self) -> None:
        """Crée les tables si elles n'existent pas."""
        try:
            with self._get_connection() as conn:
                conn.executescript(SCHEMA_SQL)
            
            # Enregistre la version du schéma
            self.set_setting("schema_version", str(SCHEMA_VERSION))
            logger.debug("✅ Schéma vérifié")

            # Settings par défaut
            defaults = {
                "auto_quarantine_mode": "balanced",   # strict / balanced / manual
                "terminate_before_quarantine": "1",   # 1 = oui, 0 = non
                "block_by_rename": "0",               # 1 = oui, 0 = non
                "verses_enabled": "1",
                "username": "",
                # ⚠️ SÉCURITÉ : l'IA est désactivée par défaut.
                # Le modèle actuel est entraîné sur des données synthétiques
                # et génère des faux positifs massifs (PDF, images...).
                # À réactiver UNIQUEMENT après migration vers EMBER/XGBoost.
                "ai_enabled": "0",
            }
            for key, value in defaults.items():
                # set_setting utilise INSERT OR REPLACE donc on ne peut pas
                # écraser. On vérifie d'abord.
                if self.get_setting(key) is None:
                    self.set_setting(key, value)

            
        except Exception as e:
            logger.error(f"❌ Erreur d'initialisation du schéma : {e}")
            raise
    
    # ========================================================================
    # SCANS
    # ========================================================================
    
    def start_scan(self, scan_type: str, target: str = "") -> Optional[int]:
        """
        Démarre un nouveau scan et retourne son ID.
        
        Args:
            scan_type: QUICK, FULL, CUSTOM
            target: Cible du scan
        
        Returns:
            ID du scan créé
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO scans (scan_type, target, started_at, status)
                VALUES (?, ?, ?, 'RUNNING')
            """, (scan_type, target, datetime.now().isoformat()))
            return cursor.lastrowid
    
    def finish_scan(self, scan_id: int, files_scanned: int, 
                     threats_found: int, status: str = "COMPLETED") -> bool:
        """Termine un scan et enregistre les résultats."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Récupère le début du scan
            cursor.execute("SELECT started_at FROM scans WHERE id = ?", (scan_id,))
            row = cursor.fetchone()
            if not row:
                return False
            
            started = datetime.fromisoformat(row["started_at"])
            finished = datetime.now()
            duration = (finished - started).total_seconds()
            
            cursor.execute("""
                UPDATE scans 
                SET finished_at = ?, duration_seconds = ?, 
                    files_scanned = ?, threats_found = ?, status = ?
                WHERE id = ?
            """, (finished.isoformat(), duration, files_scanned, 
                  threats_found, status, scan_id))
            
            return True
    
    def get_scan(self, scan_id: int) -> Optional[Dict]:
        """Récupère un scan par son ID."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def get_recent_scans(self, limit: int = 10) -> List[Dict]:
        """Récupère les N derniers scans."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM scans 
                ORDER BY started_at DESC 
                LIMIT ?
            """, (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    def get_scan_history(self, since: Optional[datetime] = None) -> List[Dict]:
        """Récupère l'historique des scans depuis une date."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if since:
                cursor.execute("""
                    SELECT * FROM scans 
                    WHERE started_at >= ?
                    ORDER BY started_at DESC
                """, (since.isoformat(),))
            else:
                cursor.execute("SELECT * FROM scans ORDER BY started_at DESC")
            return [dict(row) for row in cursor.fetchall()]
    
    # ========================================================================
    # THREATS
    # ========================================================================
    
    def add_threat(self, scan_id: Optional[int], filepath: str,
                    malware_name: str, threat_level: str,
                    description: str = "", file_hash: str = "",
                    action_taken: str = "") -> Optional[int]:
        """Enregistre une menace détectée."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO threats 
                (scan_id, filepath, malware_name, threat_level, 
                 description, file_hash, detected_at, action_taken)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (scan_id, filepath, malware_name, threat_level,
                  description, file_hash, datetime.now().isoformat(),
                  action_taken))
            return cursor.lastrowid
    
    def get_threats(self, scan_id: Optional[int] = None,
                     limit: int = 100) -> List[Dict]:
        """Récupère les menaces (filtrées par scan ou toutes)."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if scan_id:
                cursor.execute("""
                    SELECT * FROM threats WHERE scan_id = ?
                    ORDER BY detected_at DESC LIMIT ?
                """, (scan_id, limit))
            else:
                cursor.execute("""
                    SELECT * FROM threats 
                    ORDER BY detected_at DESC LIMIT ?
                """, (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    def get_threats_by_level(self, level: str) -> List[Dict]:
        """Récupère les menaces par niveau."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM threats WHERE threat_level = ?
                ORDER BY detected_at DESC
            """, (level,))
            return [dict(row) for row in cursor.fetchall()]
    
    # ========================================================================
    # QUARANTINE
    # ========================================================================
    
    def add_quarantine_entry(self, quarantine_id: str, original_path: str,
                              original_name: str, original_size: int,
                              original_hash: str, threat_name: str,
                              threat_level: str) -> bool:
        """Enregistre une entrée de quarantaine."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute("""
                    INSERT INTO quarantine 
                    (quarantine_id, original_path, original_name, original_size,
                     original_hash, threat_name, threat_level, quarantined_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (quarantine_id, original_path, original_name, original_size,
                      original_hash, threat_name, threat_level,
                      datetime.now().isoformat()))
                return True
            except sqlite3.IntegrityError:
                logger.warning(f"⚠️ Entrée déjà existante : {quarantine_id}")
                return False
    
    def mark_restored(self, quarantine_id: str) -> bool:
        """Marque un fichier comme restauré."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE quarantine 
                SET restored = 1, restored_at = ?
                WHERE quarantine_id = ?
            """, (datetime.now().isoformat(), quarantine_id))
            return cursor.rowcount > 0
    
    def get_quarantine_list(self, active_only: bool = True) -> List[Dict]:
        """Liste les fichiers en quarantaine."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if active_only:
                cursor.execute("SELECT * FROM quarantine WHERE restored = 0 ORDER BY quarantined_at DESC")
            else:
                cursor.execute("SELECT * FROM quarantine ORDER BY quarantined_at DESC")
            return [dict(row) for row in cursor.fetchall()]
    
    # ========================================================================
    # SETTINGS
    # ========================================================================
    
    def set_setting(self, key: str, value: str) -> bool:
        """Définit une configuration."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO settings (key, value, updated_at)
                VALUES (?, ?, ?)
            """, (key, value, datetime.now().isoformat()))
            return True
    
    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Récupère une configuration."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT value FROM settings WHERE key = ?", (key,))
            row = cursor.fetchone()
            return row["value"] if row else default

        # ========================================================================
    # ALERTS (comportementales + temps réel)
    # ========================================================================

    def add_alert(self, alert_type: str, severity: str, source: str,
                  target: str = "", pid: int = 0, 
                  description: str = "") -> Optional[int]:
        """
        Enregistre une alerte.
        
        Args:
            alert_type: Type (SUSPICIOUS_PATH, HIGH_CPU, REALTIME_THREAT...)
            severity: CRITICAL, HIGH, MEDIUM, LOW
            source: 'realtime' ou 'behavior'
            target: Fichier ou processus concerné
            pid: PID (si processus)
            description: Description
        
        Returns:
            ID de l'alerte créée
        """
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO alerts 
                (alert_type, severity, source, target, pid, description, detected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (alert_type, severity, source, target, pid, description,
                  datetime.now().isoformat()))
            return cursor.lastrowid

    def get_alerts(self, limit: int = 200, 
                   source: Optional[str] = None,
                   severity: Optional[str] = None,
                   unacknowledged_only: bool = False) -> List[Dict]:
        """
        Récupère les alertes avec filtres optionnels.
        
        Args:
            limit: Nombre max d'alertes
            source: Filtrer par source ('realtime' ou 'behavior')
            severity: Filtrer par sévérité (CRITICAL, HIGH, MEDIUM, LOW)
            unacknowledged_only: Seulement les non vues
        """
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        
        if source:
            query += " AND source = ?"
            params.append(source)
        
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        
        if unacknowledged_only:
            query += " AND acknowledged = 0"
        
        query += " ORDER BY detected_at DESC LIMIT ?"
        params.append(limit)
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    def acknowledge_alert(self, alert_id: int) -> bool:
        """Marque une alerte comme vue."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE id = ?",
                (alert_id,)
            )
            return cursor.rowcount > 0

    def acknowledge_all_alerts(self) -> int:
        """Marque toutes les alertes comme vues."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
            return cursor.rowcount

    def delete_alert(self, alert_id: int) -> bool:
        """Supprime une alerte."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
            return cursor.rowcount > 0

    def clear_alerts(self, keep_days: int = 30) -> int:
        """Supprime les alertes plus vieilles que N jours."""
        from datetime import timedelta
        cutoff = (datetime.now() - timedelta(days=keep_days)).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM alerts WHERE detected_at < ?", (cutoff,))
            return cursor.rowcount
    
    # ========================================================================
    # STATISTIQUES
    # ========================================================================
    
    def get_statistics(self) -> Dict[str, Any]:
        """Retourne les statistiques globales."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Total scans
            cursor.execute("SELECT COUNT(*) as c FROM scans")
            total_scans = cursor.fetchone()["c"]
            
            # Total menaces
            cursor.execute("SELECT COUNT(*) as c FROM threats")
            total_threats = cursor.fetchone()["c"]
            
            # Menaces par niveau
            cursor.execute("""
                SELECT threat_level, COUNT(*) as c 
                FROM threats GROUP BY threat_level
            """)
            by_level = {row["threat_level"]: row["c"] for row in cursor.fetchall()}
            
            # Total quarantaine
            cursor.execute("SELECT COUNT(*) as c FROM quarantine WHERE restored = 0")
            total_quarantine = cursor.fetchone()["c"]

            # Total alertes
            cursor.execute("SELECT COUNT(*) as c FROM alerts")
            total_alerts = cursor.fetchone()["c"]
            
            # Alertes non vues
            cursor.execute("SELECT COUNT(*) as c FROM alerts WHERE acknowledged = 0")
            unack_alerts = cursor.fetchone()["c"]
            
            return {
                "total_scans": total_scans,
                "total_threats": total_threats,
                "threats_by_level": by_level,
                "total_quarantine": total_quarantine,
                "total_alerts": total_alerts,
                "unacknowledged_alerts": unack_alerts,
            }
    
    def clear_history(self, keep_last_days: int = 30) -> int:
        """
        Nettoie l'historique en gardant les N derniers jours.
        
        Returns:
            Nombre d'entrées supprimées
        """
        from datetime import timedelta
        cutoff = (datetime.now() - timedelta(days=keep_last_days)).isoformat()
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM threats WHERE detected_at < ?", (cutoff,))
            deleted = cursor.rowcount
            cursor.execute("DELETE FROM scans WHERE started_at < ?", (cutoff,))
            logger.info(f"🧹 Historique nettoyé : {deleted} menaces supprimées")
            return deleted


# ============================================================================
# TEST
# ============================================================================

def test_database():
    """Test de la base de données."""
    print("\n" + "="*60)
    print("🧪 TEST DE LA BASE DE DONNÉES")
    print("="*60 + "\n")
    
    # Utilise une DB de test
    db = Database("data/test_mageni.db")
    
    # Test 1 : Créer un scan
    print("🧪 Test 1 : Créer un scan")
    scan_id = db.start_scan("QUICK", "C:\\Users\\Test")
    print(f"   Scan ID : {scan_id}\n")
    
    # Test 2 : Ajouter des menaces
    print("🧪 Test 2 : Ajouter des menaces")
    db.add_threat(scan_id, "C:\\test.exe", "Trojan.Test", "HIGH", 
                   "Trojan de test", "abc123", "QUARANTINED")
    db.add_threat(scan_id, "C:\\other.exe", "Adware.Test", "LOW",
                   "Adware", "def456", "IGNORED")
    print(f"   Menaces ajoutées\n")
    
    # Test 3 : Terminer le scan
    print("🧪 Test 3 : Terminer le scan")
    db.finish_scan(scan_id, files_scanned=150, threats_found=2)
    scan = db.get_scan(scan_id)
    print(f"   Durée : {scan['duration_seconds']:.2f}s")
    print(f"   Fichiers : {scan['files_scanned']}")
    print(f"   Menaces : {scan['threats_found']}\n")
    
    # Test 4 : Quarantaine
    print("🧪 Test 4 : Quarantaine")
    db.add_quarantine_entry("qid-001", "C:\\test.exe", "test.exe",
                              1024, "abc123", "Trojan.Test", "HIGH")
    db.add_quarantine_entry("qid-002", "C:\\other.exe", "other.exe",
                              2048, "def456", "Adware.Test", "LOW")
    items = db.get_quarantine_list()
    print(f"   Fichiers en quarantaine : {len(items)}")
    for item in items:
        print(f"      - {item['original_name']} ({item['threat_name']})\n")
    
    # Test 5 : Restauration
    print("🧪 Test 5 : Marquer comme restauré")
    db.mark_restored("qid-001")
    active = db.get_quarantine_list(active_only=True)
    print(f"   Actifs : {len(active)}\n")
    
    # Test 6 : Settings
    print("🧪 Test 6 : Settings")
    db.set_setting("theme", "dark")
    theme = db.get_setting("theme")
    print(f"   theme = {theme}\n")
    
    # Test 7 : Statistiques
    print("🧪 Test 7 : Statistiques")
    stats = db.get_statistics()
    for k, v in stats.items():
        print(f"   {k:20} : {v}")
    
    # Test 8 : Historique
    print(f"\n🧪 Test 8 : Historique récent")
    scans = db.get_recent_scans(limit=5)
    for s in scans:
        print(f"   Scan #{s['id']} ({s['scan_type']}) - {s['status']}")
    
    # Nettoyage
    if os.path.exists("data/test_mageni.db"):
        os.remove("data/test_mageni.db")
        print(f"\n🗑️  DB de test supprimée")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_database()
"""
Cache de scan pour optimiser les analyses répétées.

Permet d'éviter de re-scanner un fichier qui n'a pas été modifié
depuis le dernier scan. Gain de performance : x2 à x10 selon
la fréquence des scans.

Stockage : SQLite (table scan_cache)

Clé de cache : (chemin, taille, mtime)
Si ces 3 valeurs n'ont pas changé, on réutilise le résultat.
"""

import os
import json
import sqlite3
import threading
from typing import Optional, Dict, Any
from datetime import datetime

from mageni_core.utils.logger import get_logger

logger = get_logger()


class ScanCache:
    """
    Cache de résultats de scan.
    
    Thread-safe : peut être utilisé depuis plusieurs threads
    simultanément (scan multi-threadé).
    """
    
    def __init__(self, db_path: str = None):
        """
        Initialise le cache.
        
        Args:
            db_path: Chemin de la base SQLite
        """
        if db_path is None:
            try:
                from config import DATABASE_FILE
                db_path = DATABASE_FILE
            except ImportError:
                db_path = "data/mageni.db"
        
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_table()
        
        # Statistiques
        self._hits = 0
        self._misses = 0
    
    def _init_table(self):
        """Crée la table si elle n'existe pas."""
        with self._get_conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scan_cache (
                    filepath TEXT PRIMARY KEY,
                    size INTEGER,
                    mtime REAL,
                    verdict TEXT,
                    score INTEGER,
                    threats_json TEXT,
                    cached_at TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_cache_mtime 
                ON scan_cache(mtime)
            """)
    
    def _get_conn(self):
        """Retourne une connexion SQLite."""
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn
    
    def _get_file_signature(self, filepath: str) -> Optional[tuple]:
        """
        Retourne la signature (taille, mtime) d'un fichier.
        
        Returns:
            (size, mtime) ou None si erreur
        """
        try:
            stat = os.stat(filepath)
            return (stat.st_size, stat.st_mtime)
        except (OSError, FileNotFoundError):
            return None
    
    def get(self, filepath: str) -> Optional[Dict[str, Any]]:
        """
        Récupère un résultat depuis le cache.
        
        Vérifie que le fichier n'a pas été modifié depuis.
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            Dictionnaire avec verdict, score, threats ou None
        """
        signature = self._get_file_signature(filepath)
        if signature is None:
            return None
        
        size, mtime = signature
        
        try:
            with self._lock:
                conn = self._get_conn()
                try:
                    cursor = conn.execute("""
                        SELECT verdict, score, threats_json 
                        FROM scan_cache 
                        WHERE filepath = ? AND size = ? AND mtime = ?
                    """, (filepath, size, mtime))
                    row = cursor.fetchone()
                finally:
                    conn.close()
            
            if row is None:
                self._misses += 1
                return None
            
            # Désérialise les menaces
            threats = []
            try:
                threats_data = json.loads(row["threats_json"])
                # Recrée les objets ThreatInfo
                from mageni_core.engine.signature_detector import ThreatInfo
                for t in threats_data:
                    threats.append(ThreatInfo(
                        hash_value=t.get("hash", ""),
                        malware_name=t.get("name", ""),
                        threat_level=t.get("level", "MEDIUM"),
                        description=t.get("description", ""),
                        filepath=filepath
                    ))
            except Exception as e:
                logger.debug(f"Erreur désérialisation menaces : {e}")
            
            self._hits += 1
            return {
                "verdict": row["verdict"],
                "score": row["score"],
                "threats": threats,
            }
        
        except Exception as e:
            logger.error(f"Erreur cache get : {e}")
            return None
    
    def put(self, filepath: str, verdict: str, score: int, threats: list):
        """
        Enregistre un résultat dans le cache.
        
        Args:
            filepath: Chemin du fichier
            verdict: Verdict (CLEAN/SUSPICIOUS/INFECTED)
            score: Score de menace
            threats: Liste des ThreatInfo
        """
        signature = self._get_file_signature(filepath)
        if signature is None:
            return
        
        size, mtime = signature
        
        # Sérialise les menaces
        threats_data = [
            {
                "hash": t.hash_value,
                "name": t.malware_name,
                "level": t.threat_level,
                "description": t.description,
            }
            for t in threats
        ]
        
        try:
            with self._lock:
                conn = self._get_conn()
                try:
                    conn.execute("""
                        INSERT OR REPLACE INTO scan_cache 
                        (filepath, size, mtime, verdict, score, 
                         threats_json, cached_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        filepath, size, mtime, verdict, score,
                        json.dumps(threats_data),
                        datetime.now().isoformat()
                    ))
                    conn.commit()
                finally:
                    conn.close()
        except Exception as e:
            logger.error(f"Erreur cache put : {e}")
    
    def invalidate(self, filepath: str) -> bool:
        """Retire un fichier du cache (après action)."""
        try:
            with self._lock:
                conn = self._get_conn()
                try:
                    conn.execute("DELETE FROM scan_cache WHERE filepath = ?", (filepath,))
                    conn.commit()
                finally:
                    conn.close()
            return True
        except Exception as e:
            logger.error(f"Erreur invalidate : {e}")
            return False
    
    def clear(self) -> int:
        """Vide entièrement le cache."""
        try:
            with self._lock:
                conn = self._get_conn()
                try:
                    cursor = conn.execute("DELETE FROM scan_cache")
                    count = cursor.rowcount
                    conn.commit()
                finally:
                    conn.close()
            logger.info(f"🗑️ Cache vidé : {count} entrées supprimées")
            return count
        except Exception as e:
            logger.error(f"Erreur clear : {e}")
            return 0
    
    def cleanup_stale(self, max_entries: int = 100000) -> int:
        """
        Nettoie les entrées les plus anciennes si le cache dépasse
        une taille limite.
        
        Args:
            max_entries: Nombre maximum d'entrées à conserver
        
        Returns:
            Nombre d'entrées supprimées
        """
        try:
            with self._lock:
                conn = self._get_conn()
                try:
                    cursor = conn.execute("SELECT COUNT(*) as c FROM scan_cache")
                    total = cursor.fetchone()["c"]
                    
                    if total <= max_entries:
                        return 0
                    
                    to_delete = total - max_entries
                    conn.execute("""
                        DELETE FROM scan_cache 
                        WHERE filepath IN (
                            SELECT filepath FROM scan_cache 
                            ORDER BY cached_at ASC 
                            LIMIT ?
                        )
                    """, (to_delete,))
                    conn.commit()
                    
                    logger.info(f"🧹 Cache nettoyé : {to_delete} entrées supprimées")
                    return to_delete
                finally:
                    conn.close()
        except Exception as e:
            logger.error(f"Erreur cleanup : {e}")
            return 0
    
    def get_statistics(self) -> dict:
        """Statistiques du cache."""
        total = 0
        try:
            with self._lock:
                conn = self._get_conn()
                try:
                    cursor = conn.execute("SELECT COUNT(*) as c FROM scan_cache")
                    total = cursor.fetchone()["c"]
                finally:
                    conn.close()
        except Exception:
            pass
        
        hit_rate = 0.0
        total_lookups = self._hits + self._misses
        if total_lookups > 0:
            hit_rate = (self._hits / total_lookups) * 100
        
        return {
            "total_entries": total,
            "hits": self._hits,
            "misses": self._misses,
            "hit_rate_percent": round(hit_rate, 2),
        }
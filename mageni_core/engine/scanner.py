"""
Module Scanner - Orchestrateur principal de Mageni Antivirus.

Coordonne les détecteurs et lance les analyses :
- Analyse complète (tout le disque)
- Analyse rapide (dossiers critiques)
- Analyse personnalisée (fichier/dossier choisi)

Notions utilisées :
- Pattern Facade
- Générateurs pour la progression
- Callbacks pour le reporting
"""

import os
import time
from typing import List, Optional, Callable, Generator
from datetime import datetime

from mageni_core.utils.logger import get_logger
from mageni_core.utils.file_utils import scan_directory, is_safe_path
from mageni_core.engine.signature_detector import SignatureDetector
from mageni_core.engine.heuristic_detector import HeuristicDetector
from mageni_core.engine.yara_detector import YaraDetector
from mageni_core.engine.threat_analyzer import ThreatAnalyzer, AnalysisResult, Verdict
from mageni_core.utils.scan_cache import ScanCache
from mageni_core.management.database import Database
from mageni_core.engine.ai_detector import AIDetector

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

# Dossiers à scanner en analyse RAPIDE
QUICK_SCAN_PATHS = [
    os.path.expandvars(r"%USERPROFILE%\Downloads"),
    os.path.expandvars(r"%USERPROFILE%\Desktop"),
    os.path.expandvars(r"%USERPROFILE%\Documents"),
    os.path.expandvars(r"%TEMP%"),
    os.path.expandvars(r"%APPDATA%"),
    os.path.expandvars(r"%LOCALAPPDATA%\Temp"),
]

# Extensions à ignorer systématiquement (performance)
SKIP_EXTENSIONS = {
    '.tmp', '.temp', '.log', '.cache', '.bak',
    '.iso', '.vhd', '.vhdx',  # Images disque
}

# Taille maximale d'un fichier à analyser (500 Mo)
MAX_FILE_SIZE = 500 * 1024 * 1024


# ============================================================================
# SCANNER
# ============================================================================

class ScanType:
    """Types d'analyse disponibles."""
    QUICK = "QUICK"
    FULL = "FULL"
    CUSTOM = "CUSTOM"


class Scanner:
    """
    Orchestrateur principal des analyses de sécurité.
    """
    
    def __init__(self, use_cache: bool = True):
        """Initialise le scanner avec tous les composants."""
        self.signature_detector = SignatureDetector()
        self.heuristic_detector = HeuristicDetector()
        self.yara_detector = YaraDetector()
        self.analyzer = ThreatAnalyzer()
        self.ai_detector = AIDetector()

        self._use_cache = use_cache
        self.cache = ScanCache() if use_cache else None

        # Base de données pour l'historique
        self.db = Database()
        
        # Statistiques du dernier scan
        self._current_scan_stats = {}
        
        # État
        self._is_ready = False

        # ID du scan en cours
        self._current_scan_id = None

        # ⚠️ SÉCURITÉ : flag IA (désactivé par défaut, lu depuis la DB)
        self._ai_enabled = False
    
    def initialize(self) -> bool:
        """
        Charge les signatures et règles.
        À appeler avant tout scan.
        """
        logger.info("🔧 Initialisation du scanner Mageni...")
        
        sig_ok = self.signature_detector.load_signatures()
        # heur_ok = self.heuristic_detector.load_rules()
        heur_ok = True # Désactivé (remplacé par Sysmon)
        yara_ok = self.yara_detector.load_rules()

        # Charge l'IA (optionnel) — UNIQUEMENT si activée dans les settings
        ai_ok = False
        self._ai_enabled = self.db.get_setting("ai_enabled", "0") == "1"
        if self._ai_enabled and self.ai_detector.is_available():
            ai_ok = self.ai_detector.load_model()
        
        self._is_ready = sig_ok and heur_ok
        
        if self._is_ready:
            logger.info("✅ Scanner prêt")
            logger.info(f"   Signatures : {self.signature_detector.total_signatures}")
            logger.info(f"   Règles heuristiques : ⏸️ désactivées (remplacées par Sysmon)")
            logger.info(f"   Règles YARA : {'✅' if yara_ok else '⏸️ non chargées'}")
            logger.info(f"   IA locale : {'✅' if ai_ok else '⏸️ non disponible'}")

            # Nettoie le cache si trop grand
            if self.cache is not None:
                self.cache.cleanup_stale(max_entries=100000)

        else:
            logger.error("❌ Échec de l'initialisation")
        
        return self._is_ready

    def get_cache_statistics(self) -> dict:
            """Statistiques du cache."""
            if self.cache is None:
                return {"enabled": False}
            stats = self.cache.get_statistics()
            stats["enabled"] = True
            return stats
        
    def clear_cache(self) -> int:
            """Vide le cache."""
            if self.cache is None:
                return 0
            return self.cache.clear()
    
    def scan_file(self, filepath: str) -> AnalysisResult:
        """
        Analyse un seul fichier (avec cache si activé).
        
        Args:
            filepath: Chemin du fichier
        
        Returns:
            AnalysisResult
        """
        # Vérifications de base
        if not os.path.isfile(filepath):
            logger.warning(f"⚠️ Fichier invalide : {filepath}")
            return AnalysisResult(filepath=filepath, verdict=Verdict.CLEAN)
        
        if not is_safe_path(filepath):
            logger.warning(f"🛡️ Chemin protégé ignoré : {filepath}")
            return AnalysisResult(filepath=filepath, verdict=Verdict.CLEAN)
        
        # Ignore les extensions connues
        ext = os.path.splitext(filepath)[1].lower()
        if ext in SKIP_EXTENSIONS:
            return AnalysisResult(filepath=filepath, verdict=Verdict.CLEAN)
        
        # Vérifie la taille
        try:
            if os.path.getsize(filepath) > MAX_FILE_SIZE:
                logger.debug(f"⏭️ Fichier trop gros, ignoré : {filepath}")
                return AnalysisResult(filepath=filepath, verdict=Verdict.CLEAN)
        except OSError:
            return AnalysisResult(filepath=filepath, verdict=Verdict.CLEAN)
        
        # === CACHE ===
        if self.cache is not None:
            cached = self.cache.get(filepath)
            if cached is not None:
                logger.debug(f"⚡ Cache HIT : {filepath}")
                return AnalysisResult(
                    filepath=filepath,
                    verdict=Verdict(cached["verdict"]),
                    score=cached["score"],
                    threats=cached["threats"]
                )
        
        # === ANALYSE RÉELLE ===
        # 1. Détection par signatures (rapide)
        sig_threat = self.signature_detector.check_file(filepath)
        sig_threats = [sig_threat] if sig_threat else []
        
        # 2. Détection heuristique (rapide)
        # Heuristique désactivée (remplacée par Sysmon)
        # heur_threats = self.heuristic_detector.check_file(filepath)
        heur_threats = []

        # 2bis. Détection YARA
        yara_threats = self.yara_detector.check_file(filepath)
        heur_threats.extend(yara_threats)
        
        # 3. Analyse signatures + heuristique AVANT l'IA
        #    (pour connaître le verdict FINAL après filtrage des faux positifs)
        result = self.analyzer.analyze(filepath, sig_threats, heur_threats)
        
        # 4. Détection IA — SEULEMENT si le verdict final est CLEAN
        #    C'est le vrai test : si signatures + heuristique ont déjà
        #    trouvé quelque chose de CONFIRMÉ (après filtrage), pas besoin d'IA.
        #    L'IA est là pour les menaces INCONNUES.
        if (result.verdict == Verdict.CLEAN
                and self._ai_enabled
                and self.ai_detector._is_loaded):
            ai_threat = self.ai_detector.check_file(filepath)
            if ai_threat:
                logger.info(f"🤖 IA : {os.path.basename(filepath)} → "
                            f"{ai_threat.malware_name} "
                            f"[{ai_threat.threat_level}]")
                
                # Ajoute la menace IA au résultat
                result.threats.append(ai_threat)
                result.verdict = Verdict.SUSPICIOUS
                
                # Recalcule le score (approximatif : IA = 60)
                result.score = max(result.score, 60)
        
        # === STOCKAGE CACHE ===
        if self.cache is not None:
            self.cache.put(
                filepath, 
                result.verdict.value,
                result.score,
                result.threats
            )
        
        return result
    
    def scan_directory(self, directory: str, recursive: bool = True,
                        progress_callback: Optional[Callable] = None
                        ) -> Generator[AnalysisResult, None, None]:
        """
        Analyse un dossier et yield les résultats au fur et à mesure.
        
        Args:
            directory: Dossier à scanner
            recursive: Inclure les sous-dossiers
            progress_callback: Fonction appelée pour chaque fichier traité
        
        Yields:
            AnalysisResult pour chaque fichier analysé
        """
        files_scanned = 0
        threats_found = 0
        start_time = time.time()

        # Crée une entrée de scan dans la base
        scan_id = self.db.start_scan(
            scan_type="CUSTOM",
            target=directory
        )
        self._current_scan_id = scan_id
        
        logger.info(f"🔍 Démarrage du scan : {directory}")
        
        for filepath in scan_directory(directory, recursive=recursive):
            files_scanned += 1
            
            # Analyse du fichier
            result = self.scan_file(filepath)

            # Enregistre les menaces dans la base
            if result.verdict != Verdict.CLEAN:
                threats_found += 1
                self._save_threat_to_db(scan_id, result)
            
            # Callback de progression
            if progress_callback:
                progress_callback(files_scanned, filepath, result)
            
            
            # Yield si le fichier est intéressant (pour ne pas tout retourner)
            if result.verdict != Verdict.CLEAN:
                yield result
        
        # Statistiques finales
        # Termine le scan dans la base
        duration = time.time() - start_time
        self.db.finish_scan(
            scan_id=scan_id,
            files_scanned=files_scanned,
            threats_found=threats_found,
            status="COMPLETED"
        )
        
        self._current_scan_stats = {
            'scan_id': scan_id,
            'files_scanned': files_scanned,
            'threats_found': threats_found,
            'duration_seconds': duration,
            'files_per_second': files_scanned / duration if duration > 0 else 0
        }
        
        
        logger.info(f"✅ Scan #{scan_id} terminé : {files_scanned} fichiers en {duration:.2f}s")
        logger.info(f"   Menaces : {threats_found}")
        

    def _save_threat_to_db(self, scan_id: int, result: AnalysisResult):
        """Enregistre une menace dans la base de données."""
        try:
            # Récupère la première menace (la plus importante)
            for threat in result.threats:
                self.db.add_threat(
                    scan_id=scan_id,
                    filepath=result.filepath,
                    malware_name=threat.malware_name,
                    threat_level=threat.threat_level,
                    description=threat.description,
                    file_hash=threat.hash_value,
                    action_taken="DETECTED"
                )
        except Exception as e:
            logger.error(f"Erreur enregistrement menace : {e}")
    
    def quick_scan(self, progress_callback: Optional[Callable] = None
                    ) -> List[AnalysisResult]:
        """Analyse rapide : dossiers critiques."""
        logger.info("⚡ Démarrage du scan RAPIDE")
        
        # Crée UN SEUL scan global pour l'analyse rapide
        scan_id = self.db.start_scan(scan_type="QUICK", target="quick_paths")
        self._current_scan_id = scan_id
        
        results = []
        files_scanned = 0
        threats_found = 0
        start_time = time.time()
        
        # Compte d'abord tous les fichiers des dossiers critiques
        existing_paths = [p for p in QUICK_SCAN_PATHS if os.path.exists(p)]
        logger.info(f"📊 Comptage des fichiers dans {len(existing_paths)} dossiers...")
        total_files = self._count_multiple_paths(existing_paths, recursive=True)
        logger.info(f"   {total_files} fichiers à analyser")
        
        for path in existing_paths:
            logger.info(f"📂 Scan : {path}")
            for filepath in scan_directory(path, recursive=True):
                files_scanned += 1
                result = self.scan_file(filepath)
                
                if result.verdict != Verdict.CLEAN:
                    threats_found += 1
                    self._save_threat_to_db(scan_id, result)
                    results.append(result)
                
                if progress_callback:
                    progress_callback(files_scanned, filepath, result, total_files)
        
        # Termine le scan
        duration = time.time() - start_time
        self.db.finish_scan(scan_id, files_scanned, threats_found)
        
        self._current_scan_stats = {
            'scan_id': scan_id,
            'files_scanned': files_scanned,
            'threats_found': threats_found,
            'duration_seconds': duration,
            'files_per_second': files_scanned / duration if duration > 0 else 0
        }
        
        logger.info(f"✅ Scan rapide #{scan_id} terminé : {files_scanned} fichiers en {duration:.2f}s")
        return results
    
    def full_scan(self, progress_callback: Optional[Callable] = None
                   ) -> List[AnalysisResult]:
        """Analyse complète : tous les disques."""
        logger.info("🔍 Démarrage du scan COMPLET")
        
        scan_id = self.db.start_scan(scan_type="FULL", target="all_drives")
        self._current_scan_id = scan_id
        
        results = []
        files_scanned = 0
        threats_found = 0
        start_time = time.time()
        
        drives = self._get_available_drives()
        logger.info(f"💾 Lecteurs détectés : {drives}")
        
        # Compte le total (peut être long pour un scan complet)
        logger.info(f"📊 Comptage des fichiers sur tous les disques...")
        logger.info(f"   (peut prendre plusieurs minutes sur un gros disque)")
        total_files = self._count_multiple_paths(drives, recursive=True)
        logger.info(f"   {total_files} fichiers à analyser")
        
        for drive in drives:
            logger.info(f"📂 Scan du lecteur : {drive}")
            for filepath in scan_directory(drive, recursive=True):
                files_scanned += 1
                result = self.scan_file(filepath)
                
                if result.verdict != Verdict.CLEAN:
                    threats_found += 1
                    self._save_threat_to_db(scan_id, result)
                    results.append(result)
                
                if progress_callback:
                    progress_callback(files_scanned, filepath, result, total_files)
        
        duration = time.time() - start_time
        self.db.finish_scan(scan_id, files_scanned, threats_found)
        
        self._current_scan_stats = {
            'scan_id': scan_id,
            'files_scanned': files_scanned,
            'threats_found': threats_found,
            'duration_seconds': duration,
            'files_per_second': files_scanned / duration if duration > 0 else 0
        }
        
        logger.info(f"✅ Scan complet #{scan_id} terminé : {files_scanned} fichiers en {duration:.2f}s")
        return results
    
    def custom_scan(self, path: str, progress_callback: Optional[Callable] = None
                     ) -> List[AnalysisResult]:
        """Analyse personnalisée."""
        logger.info(f"🎯 Scan personnalisé : {path}")
        
        if not os.path.exists(path):
            logger.error(f"❌ Chemin introuvable : {path}")
            return []
        
        # Crée le scan
        scan_id = self.db.start_scan(scan_type="CUSTOM", target=path)
        self._current_scan_id = scan_id
        
        results = []
        files_scanned = 0
        threats_found = 0
        start_time = time.time()
        total_files = 0
        
        if os.path.isfile(path):
            # Un seul fichier
            total_files = 1
            files_scanned = 1
            result = self.scan_file(path)
            
            if progress_callback:
                progress_callback(1, path, result, total_files)
            
            if result.verdict != Verdict.CLEAN:
                threats_found = 1
                self._save_threat_to_db(scan_id, result)
                results.append(result)
        else:
            # ⚡ NOUVEAU : comptage en parallèle dans un thread
            import threading
            
            count_result = {"total": 0, "done": False}
            count_lock = threading.Lock()
            
            def count_worker():
                """Compte les fichiers en arrière-plan."""
                try:
                    count = self._count_files(path, recursive=True)
                    with count_lock:
                        count_result["total"] = count
                        count_result["done"] = True
                    logger.info(f"📊 Comptage terminé : {count} fichiers dans {path}")
                except Exception as e:
                    logger.error(f"Erreur comptage : {e}")
                    with count_lock:
                        count_result["done"] = True
            
            count_thread = threading.Thread(target=count_worker, daemon=True)
            count_thread.start()
            logger.info(f"🚀 Scan démarré (comptage en arrière-plan)")
            
            # Scan immédiat, sans attendre le comptage
            for filepath in scan_directory(path, recursive=True):
                files_scanned += 1
                result = self.scan_file(filepath)
                
                if result.verdict != Verdict.CLEAN:
                    threats_found += 1
                    self._save_threat_to_db(scan_id, result)
                    results.append(result)
                
                # Lit le total courant (mis à jour par le thread de comptage)
                with count_lock:
                    total_files = count_result["total"]
                
                if progress_callback:
                    progress_callback(files_scanned, filepath, result, total_files)
        
        duration = time.time() - start_time
        self.db.finish_scan(scan_id, files_scanned, threats_found)
        
        self._current_scan_stats = {
            'scan_id': scan_id,
            'files_scanned': files_scanned,
            'threats_found': threats_found,
            'duration_seconds': duration,
            'files_per_second': files_scanned / duration if duration > 0 else 0
        }
        
        logger.info(f"✅ Scan personnalisé #{scan_id} terminé : {files_scanned} fichiers en {duration:.2f}s")
        return results

    def _count_files(self, directory: str, recursive: bool = True) -> int:
        """
        Compte le nombre de fichiers dans un dossier.
        
        Cette opération est rapide (juste un parcours de l'arborescence)
        et permet d'afficher un pourcentage précis pendant le scan.
        
        Args:
            directory: Chemin du dossier
            recursive: Inclure les sous-dossiers
        
        Returns:
            Nombre de fichiers
        """
        from mageni_core.utils.file_utils import scan_directory
        
        count = 0
        try:
            for _ in scan_directory(directory, recursive=recursive):
                count += 1
        except Exception:
            pass
        return count
    
    def _count_multiple_paths(self, paths: list, recursive: bool = True) -> int:
        """Compte les fichiers dans plusieurs chemins."""
        total = 0
        for path in paths:
            if os.path.exists(path):
                total += self._count_files(path, recursive)
        return total
    
    def _get_available_drives(self) -> List[str]:
        """
        Détecte les lecteurs disponibles (Windows).
        """
        drives = []
        
        # Sur Windows : teste C: à Z:
        if os.name == 'nt':
            import string
            for letter in string.ascii_uppercase:
                drive = f"{letter}:\\"
                if os.path.exists(drive):
                    drives.append(drive)
        else:
            drives = ['/']
        
        return drives
    
    def get_last_scan_stats(self) -> dict:
        """Retourne les stats du dernier scan."""
        return self._current_scan_stats.copy()
    
    @property
    def is_ready(self) -> bool:
        """Vérifie si le scanner est prêt."""
        return self._is_ready


# ============================================================================
# TEST
# ============================================================================

def test_scanner():
    """Test du scanner."""
    print("\n" + "="*60)
    print("🧪 TEST DU SCANNER MAGENI")
    print("="*60 + "\n")
    
    scanner = Scanner()
    
    # Initialisation
    if not scanner.initialize():
        print("❌ Échec de l'initialisation")
        return
    
    # Crée des fichiers de test
    test_dir = "test_scan_folder"
    os.makedirs(test_dir, exist_ok=True)
    
    files = {
        "notes.txt": "Notes inoffensives",
        "malware.pdf.exe": "fake executable",
        "script.ps1": "powershell.exe -enc SGVsbG8=",
        "photo.jpg": "fake image data",
        "svchost.exe": "fake system file",
    }
    
    for name, content in files.items():
        with open(os.path.join(test_dir, name), 'w') as f:
            f.write(content)
    
    print(f"\n📁 Dossier de test créé : {test_dir}")
    print(f"   Fichiers : {len(files)}\n")
    
    # Scan personnalisé avec callback
    def progress(count, filepath, result):
        status = "🚨" if result.verdict != Verdict.CLEAN else "✅"
        print(f"   {status} [{count}] {os.path.basename(filepath):25} -> {result.verdict.value}")
    
    print("🔍 Scan en cours...\n")
    threats = scanner.custom_scan(test_dir, progress_callback=progress)
    
    # Résumé
    print(f"\n📊 RÉSULTAT DU SCAN")
    print(f"   Menaces trouvées : {len(threats)}")
    
    for threat in threats:
        print(f"\n   🚨 {os.path.basename(threat.filepath)}")
        print(f"      Verdict : {threat.verdict.value}")
        print(f"      Score : {threat.score}")
        print(f"      Sévérité max : {threat.get_highest_severity()}")
        for t in threat.threats:
            print(f"      - {t.malware_name} [{t.threat_level}]")
    
    # Statistiques
    stats = scanner.get_last_scan_stats()
    print(f"\n📈 Statistiques :")
    for key, value in stats.items():
        if isinstance(value, float):
            print(f"   {key:20} : {value:.2f}")
        else:
            print(f"   {key:20} : {value}")
    
    # Nettoyage
    import shutil
    shutil.rmtree(test_dir)
    print(f"\n🗑️  Dossier de test supprimé")
    
    print("\n" + "="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")



if __name__ == "__main__":
    test_scanner()
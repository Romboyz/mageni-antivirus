"""
Module de planification pour Mageni Antivirus.

Permet de programmer des analyses automatiques :
- Quotidiennes (ex: 3h du matin)
- Hebdomadaires (ex: dimanche 2h)
- Personnalisées (intervalle, heure fixe)

Utilise la bibliothèque 'schedule' (déjà installée).

Notions utilisées :
- Module schedule (planification)
- Threading (exécution en arrière-plan)
- Persistance JSON des tâches planifiées
"""

import os
import json
import time
import threading
from datetime import datetime
from typing import List, Dict, Optional, Callable, Any

import schedule

from mageni_core.utils.logger import get_logger

logger = get_logger()


# ============================================================================
# CONSTANTES
# ============================================================================

SCHEDULE_CONFIG_FILE = "data/schedule_config.json"


# ============================================================================
# GESTIONNAIRE DE PLANIFICATION
# ============================================================================

class ScanScheduler:
    """
    Planificateur d'analyses automatiques.
    
    Responsabilités :
    - Enregistrer des tâches planifiées
    - Démarrer/arrêter le thread de planification
    - Persister la configuration
    - Exécuter les scans aux heures prévues
    """
    
    def __init__(self, scan_callback: Optional[Callable] = None):
        """
        Initialise le planificateur.
        
        Args:
            scan_callback: Fonction à appeler pour lancer un scan
                           Signature: callback(scan_type, target)
        """
        self.scan_callback = scan_callback
        self.config_file = SCHEDULE_CONFIG_FILE
        
        # Thread d'exécution
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._stop_event = threading.Event()
        
        # Charge la configuration
        os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
        self._config = self._load_config()
        
        # Restaure les tâches planifiées
        self._restore_schedules()
    
    def _load_config(self) -> Dict[str, Any]:
        """Charge la configuration depuis le disque."""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError) as e:
                logger.error(f"❌ Config invalide, réinitialisation : {e}")
        
        return {
            "version": "1.0",
            "tasks": []
        }
    
    def _save_config(self) -> None:
        """Sauvegarde la configuration sur le disque."""
        try:
            with open(self.config_file, 'w', encoding='utf-8') as f:
                json.dump(self._config, f, indent=2, ensure_ascii=False)
        except IOError as e:
            logger.error(f"❌ Impossible de sauvegarder la config : {e}")
    
    def _restore_schedules(self) -> None:
        """Restaure les tâches planifiées depuis la config."""
        for task in self._config.get("tasks", []):
            self._register_task(task, save=False)
    
    def _register_task(self, task: Dict[str, Any], save: bool = True) -> bool:
        """
        Enregistre une tâche dans le planificateur 'schedule'.
        
        Args:
            task: Dictionnaire de la tâche
            save: Si True, sauvegarde la config
        
        Returns:
            True si succès
        """
        try:
            task_type = task.get("type")
            scan_type = task.get("scan_type", "QUICK")
            target = task.get("target", "")
            task_id = task.get("id")
            
            # Crée la fonction à exécuter
            def job():
                logger.info(f"⏰ Exécution tâche planifiée : {task_id}")
                if self.scan_callback:
                    try:
                        self.scan_callback(scan_type, target)
                    except Exception as e:
                        logger.error(f"❌ Erreur d'exécution : {e}")
            
            # Programme selon le type
            if task_type == "daily":
                time_str = task.get("time", "03:00")
                schedule.every().day.at(time_str).do(job).tag(task_id)
                logger.info(f"   📅 Quotidien à {time_str}")
            
            elif task_type == "weekly":
                day = task.get("day", "sunday").lower()
                time_str = task.get("time", "02:00")
                # Récupère le jour de la semaine
                day_scheduler = getattr(schedule.every(), day)
                day_scheduler.at(time_str).do(job).tag(task_id)
                logger.info(f"   📅 Hebdomadaire le {day} à {time_str}")
            
            elif task_type == "interval":
                hours = task.get("hours", 0)
                minutes = task.get("minutes", 0)
                
                if hours > 0:
                    schedule.every(hours).hours.do(job).tag(task_id)
                elif minutes > 0:
                    schedule.every(minutes).minutes.do(job).tag(task_id)
                else:
                    logger.warning(f"⚠️ Intervalle invalide pour {task_id}")
                    return False
                logger.info(f"   📅 Toutes les {hours}h {minutes}min")
            
            else:
                logger.warning(f"⚠️ Type de tâche inconnu : {task_type}")
                return False
            
            if save and task not in self._config["tasks"]:
                self._config["tasks"].append(task)
                self._save_config()
            
            return True
            
        except Exception as e:
            logger.error(f"❌ Erreur enregistrement tâche : {e}")
            return False
    
    def add_daily_task(self, scan_type: str = "QUICK", 
                        time_str: str = "03:00",
                        target: str = "") -> str:
        """
        Ajoute une tâche quotidienne.
        
        Args:
            scan_type: QUICK, FULL, CUSTOM
            time_str: Heure au format HH:MM
            target: Cible (si CUSTOM)
        
        Returns:
            ID de la tâche
        """
        task_id = f"daily_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        task = {
            "id": task_id,
            "type": "daily",
            "time": time_str,
            "scan_type": scan_type,
            "target": target,
            "created": datetime.now().isoformat()
        }
        
        if self._register_task(task):
            logger.info(f"✅ Tâche quotidienne ajoutée : {task_id}")
            return task_id
        return ""
    
    def add_weekly_task(self, day: str, time_str: str = "02:00",
                         scan_type: str = "FULL", target: str = "") -> str:
        """
        Ajoute une tâche hebdomadaire.
        
        Args:
            day: monday, tuesday, ..., sunday
            time_str: HH:MM
            scan_type: Type de scan
            target: Cible
        """
        task_id = f"weekly_{day}_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        task = {
            "id": task_id,
            "type": "weekly",
            "day": day,
            "time": time_str,
            "scan_type": scan_type,
            "target": target,
            "created": datetime.now().isoformat()
        }
        
        if self._register_task(task):
            logger.info(f"✅ Tâche hebdomadaire ajoutée : {task_id}")
            return task_id
        return ""
    
    def add_interval_task(self, hours: int = 0, minutes: int = 0,
                           scan_type: str = "QUICK", target: str = "") -> str:
        """
        Ajoute une tâche à intervalle régulier.
        """
        task_id = f"interval_{datetime.now().strftime('%Y%m%d%H%M%S')}"
        task = {
            "id": task_id,
            "type": "interval",
            "hours": hours,
            "minutes": minutes,
            "scan_type": scan_type,
            "target": target,
            "created": datetime.now().isoformat()
        }
        
        if self._register_task(task):
            logger.info(f"✅ Tâche intervalle ajoutée : {task_id}")
            return task_id
        return ""
    
    def list_tasks(self) -> List[Dict[str, Any]]:
        """Liste toutes les tâches planifiées."""
        return self._config.get("tasks", []).copy()
    
    def remove_task(self, task_id: str) -> bool:
        """
        Supprime une tâche.
        
        Args:
            task_id: ID de la tâche
        
        Returns:
            True si succès
        """
        # Retire de la config
        original_len = len(self._config["tasks"])
        self._config["tasks"] = [
            t for t in self._config["tasks"] if t["id"] != task_id
        ]
        
        if len(self._config["tasks"]) == original_len:
            logger.warning(f"⚠️ Tâche introuvable : {task_id}")
            return False
        
        # Retire du scheduler
        try:
            schedule.clear(task_id)
        except Exception:
            pass
        
        self._save_config()
        logger.info(f"🗑️ Tâche supprimée : {task_id}")
        return True
    
    def clear_all_tasks(self) -> int:
        """Supprime toutes les tâches."""
        count = len(self._config["tasks"])
        schedule.clear()
        self._config["tasks"] = []
        self._save_config()
        logger.info(f"🗑️ {count} tâches supprimées")
        return count
    
    def start(self) -> bool:
        """
        Démarre le thread de planification.
        
        Le thread tourne en arrière-plan et exécute les tâches.
        """
        if self._running:
            logger.warning("⚠️ Le scheduler tourne déjà")
            return False
        
        self._running = True
        self._stop_event.clear()
        
        self._thread = threading.Thread(
            target=self._run_loop,
            daemon=True,
            name="MageniScheduler"
        )
        self._thread.start()
        
        logger.info("▶️ Scheduler démarré")
        return True
    
    def _run_loop(self) -> None:
        """Boucle principale du thread."""
        logger.info("🔄 Boucle de planification active")
        
        while not self._stop_event.is_set():
            try:
                schedule.run_pending()
                # Vérifie toutes les 30 secondes
                self._stop_event.wait(timeout=30)
            except Exception as e:
                logger.error(f"❌ Erreur dans la boucle : {e}")
                time.sleep(10)
        
        logger.info("⏹️ Boucle de planification arrêtée")
    
    def stop(self) -> None:
        """Arrête le scheduler."""
        if not self._running:
            return
        
        logger.info("⏹️ Arrêt du scheduler...")
        self._stop_event.set()
        self._running = False
        
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        
        logger.info("✅ Scheduler arrêté")
    
    def is_running(self) -> bool:
        """Vérifie si le scheduler tourne."""
        return self._running
    
    def get_next_runs(self) -> List[Dict[str, Any]]:
        """
        Retourne les prochaines exécutions planifiées.
        """
        next_runs = []
        for job in schedule.get_jobs():
            next_runs.append({
                "task_id": list(job.tags)[0] if job.tags else "unknown",
                "next_run": job.next_run.isoformat() if job.next_run else None,
                "interval": str(job.interval),
                "unit": job.unit
            })
        return next_runs


# ============================================================================
# TEST
# ============================================================================

def test_scheduler():
    """Test du planificateur."""
    print("\n" + "="*60)
    print("🧪 TEST DU PLANIFICATEUR")
    print("="*60 + "\n")
    
    # Callback de test
    def fake_scan(scan_type, target):
        print(f"   🚀 Scan déclenché : {scan_type} sur {target}")
    
    # Utilise un fichier de config de test
    import mageni_core.management.scheduler as sched_module
    sched_module.SCHEDULE_CONFIG_FILE = "data/test_schedule.json"
    
    scheduler = ScanScheduler(scan_callback=fake_scan)
    
    # Test 1 : Tâche quotidienne
    print("🧪 Test 1 : Tâche quotidienne")
    tid1 = scheduler.add_daily_task("QUICK", "03:00")
    print(f"   ID : {tid1}\n")
    
    # Test 2 : Tâche hebdomadaire
    print("🧪 Test 2 : Tâche hebdomadaire")
    tid2 = scheduler.add_weekly_task("sunday", "02:00", "FULL")
    print(f"   ID : {tid2}\n")
    
    # Test 3 : Tâche intervalle
    print("🧪 Test 3 : Tâche intervalle")
    tid3 = scheduler.add_interval_task(minutes=1, scan_type="QUICK")
    print(f"   ID : {tid3}\n")
    
    # Test 4 : Liste des tâches
    print("🧪 Test 4 : Liste des tâches")
    tasks = scheduler.list_tasks()
    print(f"   Total : {len(tasks)}")
    for t in tasks:
        print(f"   - [{t['type']}] {t['id']}")
    print()
    
    # Test 5 : Prochaines exécutions
    print("🧪 Test 5 : Prochaines exécutions")
    next_runs = scheduler.get_next_runs()
    for run in next_runs:
        print(f"   {run['task_id']} -> {run['next_run']}")
    print()
    
    # Test 6 : Démarrage du scheduler
    print("🧪 Test 6 : Démarrage du scheduler")
    scheduler.start()
    print(f"   Running : {scheduler.is_running()}\n")
    
    # Test 7 : Attente courte pour tester
    print("🧪 Test 7 : Attente de 3 secondes...")
    time.sleep(3)
    print(f"   Toujours actif : {scheduler.is_running()}\n")
    
    # Test 8 : Suppression
    print("🧪 Test 8 : Suppression d'une tâche")
    scheduler.remove_task(tid1)
    print(f"   Tâches restantes : {len(scheduler.list_tasks())}\n")
    
    # Test 9 : Arrêt
    print("🧪 Test 9 : Arrêt")
    scheduler.stop()
    print(f"   Running : {scheduler.is_running()}\n")
    
    # Nettoyage
    if os.path.exists("data/test_schedule.json"):
        os.remove("data/test_schedule.json")
    
    print("="*60)
    print("✅ TESTS TERMINÉS")
    print("="*60 + "\n")


if __name__ == "__main__":
    test_scheduler()
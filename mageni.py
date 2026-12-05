"""
Point d'entrée CLI de Mageni Antivirus.

Interface en ligne de commande qui orchestre tous les modules.

Usage :
    python mageni.py scan quick
    python mageni.py scan full
    python mageni.py scan path <chemin>
    python mageni.py quarantine list
    python mageni.py quarantine restore <id>
    python mageni.py history
    python mageni.py report
    python mageni.py update signatures
    python mageni.py update rules
    python mageni.py monitor usb
"""

import sys
import os
import argparse
from datetime import datetime

# Ajoute le dossier courant au PYTHONPATH (pour importer mageni_core)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mageni_core.utils.logger import get_logger
from mageni_core.engine.scanner import Scanner, ScanType
from mageni_core.engine.threat_analyzer import Verdict
from mageni_core.protection.quarantine import QuarantineManager
from mageni_core.protection.remover import SecureRemover
from mageni_core.management.database import Database
from mageni_core.management.history_manager import HistoryManager
from mageni_core.management.scheduler import ScanScheduler
from mageni_core.updater.signature_updater import SignatureUpdater
from mageni_core.updater.rules_updater import RulesUpdater

logger = get_logger()


# ============================================================================
# COULEURS ANSI POUR LA CONSOLE
# ============================================================================

class Color:
    """Codes couleur ANSI pour embellir la console."""
    RESET = '\033[0m'
    BOLD = '\033[1m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    GRAY = '\033[90m'


def colored(text: str, color: str) -> str:
    """Colorise un texte pour la console."""
    return f"{color}{text}{Color.RESET}"


# ============================================================================
# BANNIÈRE
# ============================================================================

BANNER = f"""
{Color.CYAN}{Color.BOLD}
    ╔══════════════════════════════════════════════════════════╗
    ║                                                          ║
    ║     ███╗   ███╗ █████╗  ██████╗ ███████╗███╗   ██╗██╗    ║
    ║     ████╗ ████║██╔══██╗██╔════╝ ██╔════╝████╗  ██║██║    ║
    ║     ██╔████╔██║███████║██║  ███╗█████╗  ██╔██╗ ██║██║    ║
    ║     ██║╚██╔╝██║██╔══██║██║   ██║██╔══╝  ██║╚██╗██║██║    ║
    ║     ██║ ╚═╝ ██║██║  ██║╚██████╔╝███████╗██║ ╚████║██║    ║
    ║     ╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝    ║
    ║                                                          ║
    ║              🛡️  Antivirus Version 1.0  🛡️              ║
    ║                                                          ║
    ╚══════════════════════════════════════════════════════════╝
{Color.RESET}"""


# ============================================================================
# HELPERS D'AFFICHAGE
# ============================================================================

def print_header(title: str) -> None:
    """Affiche un en-tête de section."""
    print()
    print(colored("═" * 60, Color.CYAN))
    print(colored(f"  {title}", Color.CYAN + Color.BOLD))
    print(colored("═" * 60, Color.CYAN))
    print()


def print_success(msg: str) -> None:
    """Message de succès."""
    print(colored(f"✅ {msg}", Color.GREEN))


def print_error(msg: str) -> None:
    """Message d'erreur."""
    print(colored(f"❌ {msg}", Color.RED))


def print_warning(msg: str) -> None:
    """Message d'avertissement."""
    print(colored(f"⚠️  {msg}", Color.YELLOW))


def print_info(msg: str) -> None:
    """Message d'information."""
    print(colored(f"ℹ️  {msg}", Color.BLUE))


def verdict_color(verdict: str) -> str:
    """Retourne la couleur associée à un verdict."""
    colors = {
        'CLEAN': Color.GREEN,
        'SUSPICIOUS': Color.YELLOW,
        'INFECTED': Color.RED
    }
    return colors.get(verdict, Color.WHITE)


def format_duration(seconds: float) -> str:
    """Formate une durée."""
    if seconds < 60:
        return f"{seconds:.2f}s"
    minutes = int(seconds // 60)
    secs = seconds % 60
    return f"{minutes}m {secs:.1f}s"


# ============================================================================
# INITIALISATION
# ============================================================================

def create_scanner() -> Scanner:
    """Crée et initialise un scanner."""
    scanner = Scanner()
    if not scanner.initialize():
        print_error("Échec de l'initialisation du scanner")
        print_info("Vérifiez que les fichiers signatures et règles existent :")
        print_info("  - data/signatures/malware_signatures.txt")
        print_info("  - data/rules/heuristic_rules.json")
        sys.exit(1)
    return scanner


# ============================================================================
# COMMANDES : SCAN
# ============================================================================

def cmd_scan_quick(args) -> int:
    """Analyse rapide."""
    print_header("⚡ ANALYSE RAPIDE")
    scanner = create_scanner()
    
    def progress(count, filepath, result):
        if result.verdict != Verdict.CLEAN:
            v_color = verdict_color(result.verdict.value)
            name = os.path.basename(filepath)
            print(f"  {colored('🚨', Color.RED)} [{count:4d}] "
                  f"{name[:40]:40} {colored(result.verdict.value, v_color)}")
    
    results = scanner.quick_scan(progress_callback=progress)
    
    stats = scanner.get_last_scan_stats()
    print()
    print_success(f"Analyse terminée en {format_duration(stats['duration_seconds'])}")
    print_info(f"Fichiers scannés : {stats['files_scanned']}")
    print_info(f"Menaces trouvées : {stats['threats_found']}")
    
    if results:
        print()
        print_warning(f"{len(results)} menace(s) détectée(s) :")
        for r in results:
            v_color = verdict_color(r.verdict.value)
            print(f"  {colored('•', Color.RED)} {r.filepath}")
            print(f"      Verdict : {colored(r.verdict.value, v_color)} | "
                  f"Score : {r.score}")
    return 0


def cmd_scan_full(args) -> int:
    """Analyse complète."""
    print_header("🔍 ANALYSE COMPLÈTE")
    print_warning("Cette analyse peut prendre plusieurs heures.")
    
    # Demande confirmation
    try:
        response = input(colored("Continuer ? [o/N] : ", Color.YELLOW)).strip().lower()
    except (KeyboardInterrupt, EOFError):
        print()
        return 1
    
    if response not in ('o', 'oui', 'y', 'yes'):
        print_info("Annulé")
        return 0
    
    scanner = create_scanner()
    
    def progress(count, filepath, result):
        if result.verdict != Verdict.CLEAN:
            v_color = verdict_color(result.verdict.value)
            print(f"  {colored('🚨', Color.RED)} [{count:6d}] "
                  f"{result.verdict.value} : {filepath}")
    
    results = scanner.full_scan(progress_callback=progress)
    
    stats = scanner.get_last_scan_stats()
    print()
    print_success(f"Analyse terminée en {format_duration(stats['duration_seconds'])}")
    print_info(f"Fichiers scannés : {stats['files_scanned']}")
    print_info(f"Menaces trouvées : {stats['threats_found']}")
    
    return 0


def cmd_scan_path(args) -> int:
    """Analyse personnalisée."""
    target = args.path
    print_header(f"🎯 ANALYSE : {target}")
    
    if not os.path.exists(target):
        print_error(f"Chemin introuvable : {target}")
        return 1
    
    scanner = create_scanner()
    
    def progress(count, filepath, result):
        status = colored("✅", Color.GREEN) if result.verdict == Verdict.CLEAN \
                 else colored("🚨", Color.RED)
        name = os.path.basename(filepath) or filepath
        print(f"  {status} [{count:4d}] {name[:50]}")
    
    results = scanner.custom_scan(target, progress_callback=progress)
    
    stats = scanner.get_last_scan_stats()
    print()
    print_success(f"Analyse terminée en {format_duration(stats['duration_seconds'])}")
    print_info(f"Fichiers scannés : {stats['files_scanned']}")
    
    if results:
        print()
        print_warning(f"{len(results)} menace(s) détectée(s) :")
        for r in results:
            v_color = verdict_color(r.verdict.value)
            print(f"\n  {colored('🚨', Color.RED)} {r.filepath}")
            print(f"     Verdict : {colored(r.verdict.value, v_color)} "
                  f"(score={r.score})")
            for t in r.threats:
                print(f"     • {t.malware_name} [{t.threat_level}]")
            
            # Demande mise en quarantaine
            try:
                resp = input(colored(
                    "  Mettre en quarantaine ? [o/N] : ", Color.YELLOW
                )).strip().lower()
                if resp in ('o', 'oui', 'y', 'yes'):
                    qm = QuarantineManager()
                    if r.threats:
                        qid = qm.quarantine_file(r.filepath, r.threats[0])
                        if qid:
                            print_success(f"Mis en quarantaine (ID: {qid[:8]}...)")
                        else:
                            print_error("Échec de la mise en quarantaine")
            except (KeyboardInterrupt, EOFError):
                print()
                break
    else:
        print_success("Aucune menace détectée")
    
    return 0


# ============================================================================
# COMMANDES : QUARANTAINE
# ============================================================================

def cmd_quarantine_list(args) -> int:
    """Liste les fichiers en quarantaine."""
    print_header("🔒 QUARANTAINE")
    
    qm = QuarantineManager()
    items = qm.list_quarantined()
    
    # Filtre
    if not args.all:
        items = [i for i in items if not i.get("restored")]
    
    if not items:
        print_info("Aucun fichier en quarantaine")
        return 0
    
    print(f"{len(items)} fichier(s) :\n")
    for item in items:
        status = "♻️  restauré" if item.get("restored") else "🔒 actif"
        print(f"  {colored(item['id'][:8], Color.CYAN)}... | "
              f"{item['original_name'][:30]:30} | "
              f"{item['threat_level']:8} | {status}")
        print(f"      Menace : {item['threat_name']}")
        print(f"      Chemin : {item['original_path']}")
        print(f"      Date   : {item['quarantine_date'][:19]}")
        print()
    
    return 0


def cmd_quarantine_restore(args) -> int:
    """Restaure un fichier."""
    print_header("♻️  RESTAURATION")
    
    qm = QuarantineManager()
    # Cherche par préfixe (les 8 premiers caractères suffisent)
    full_id = None
    for item in qm.list_quarantined():
        if item['id'].startswith(args.id):
            full_id = item['id']
            break
    
    if not full_id:
        print_error(f"ID introuvable : {args.id}")
        return 1
    
    if qm.restore_file(full_id, args.output):
        print_success("Fichier restauré")
        return 0
    else:
        print_error("Échec de la restauration")
        return 1


def cmd_quarantine_delete(args) -> int:
    """Supprime définitivement."""
    print_header("🗑️  SUPPRESSION DÉFINITIVE")
    
    qm = QuarantineManager()
    full_id = None
    for item in qm.list_quarantined():
        if item['id'].startswith(args.id):
            full_id = item['id']
            break
    
    if not full_id:
        print_error(f"ID introuvable : {args.id}")
        return 1
    
    try:
        resp = input(colored(
            "⚠️  Supprimer définitivement ? [o/N] : ", Color.RED
        )).strip().lower()
        if resp not in ('o', 'oui', 'y', 'yes'):
            print_info("Annulé")
            return 0
    except (KeyboardInterrupt, EOFError):
        return 1
    
    if qm.delete_permanently(full_id):
        print_success("Supprimé définitivement")
        return 0
    else:
        print_error("Échec")
        return 1


# ============================================================================
# COMMANDES : HISTORIQUE / RAPPORTS
# ============================================================================

def cmd_history(args) -> int:
    """Affiche l'historique."""
    print_header("📜 HISTORIQUE")
    
    hm = HistoryManager()
    limit = args.limit or 20
    scans = hm.get_scans(limit=limit)
    
    if not scans:
        print_info("Aucun scan dans l'historique")
        return 0
    
    print(f"{len(scans)} dernier(s) scan(s) :\n")
    for s in scans:
        icon = "✅" if s["status"] == "COMPLETED" else "⏳"
        duration = s.get("duration_seconds") or 0
        threats = s.get("threats_found", 0)
        threats_color = Color.RED if threats > 0 else Color.GREEN
        
        print(f"  {icon} #{s['id']:<4} | "
              f"{s['scan_type']:8} | "
              f"{format_duration(duration):>10} | "
              f"{s.get('files_scanned', 0):6} fichiers | "
              f"{colored(str(threats) + ' menaces', threats_color)}")
        print(f"       Démarré : {s['started_at'][:19]}")
        if s.get('target'):
            print(f"       Cible   : {s['target']}")
        print()
    
    return 0


def cmd_report(args) -> int:
    """Affiche un rapport."""
    hm = HistoryManager()
    
    if args.scan_id:
        print(hm.generate_report(args.scan_id))
    else:
        print(hm.generate_global_report())
    
    return 0


def cmd_stats(args) -> int:
    """Affiche les statistiques."""
    print_header("📊 STATISTIQUES")
    
    hm = HistoryManager()
    stats = hm.get_statistics()
    
    print(f"  Scans totaux        : {stats['total_scans']}")
    print(f"  Fichiers scannés    : {stats['total_files_scanned']}")
    print(f"  Menaces totales     : {stats['total_threats']}")
    print(f"  En quarantaine      : {stats['total_quarantine']}")
    print(f"  Durée moyenne       : {format_duration(stats['average_scan_duration'])}")
    print()
    
    by_level = stats.get("threats_by_level", {})
    if by_level:
        print(colored("  Menaces par niveau :", Color.CYAN))
        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            count = by_level.get(level, 0)
            if count > 0:
                color = {"CRITICAL": Color.RED, "HIGH": Color.RED,
                         "MEDIUM": Color.YELLOW, "LOW": Color.BLUE}[level]
                print(f"    {level:10} : {colored(str(count), color)}")
    
    return 0


# ============================================================================
# COMMANDES : MISE À JOUR
# ============================================================================

def cmd_update_signatures(args) -> int:
    """Met à jour les signatures."""
    print_header("🔄 MISE À JOUR DES SIGNATURES")
    
    updater = SignatureUpdater()
    
    if args.file:
        # Mise à jour depuis un fichier local
        success, msg = updater.update_from_local_file(args.file)
    else:
        # Téléchargement depuis l'URL
        success, msg = updater.download_signatures(args.url)
    
    if success:
        print_success(msg)
        return 0
    else:
        print_error(msg)
        return 1


def cmd_update_rules(args) -> int:
    """Met à jour les règles heuristiques."""
    print_header("🔄 MISE À JOUR DES RÈGLES")
    
    updater = RulesUpdater()
    
    if args.file:
        success, msg = updater.update_from_local_file(args.file)
    else:
        success, msg = updater.download_rules(args.url)
    
    if success:
        print_success(msg)
        return 0
    else:
        print_error(msg)
        return 1


# ============================================================================
# COMMANDES : SURVEILLANCE
# ============================================================================

def cmd_monitor_usb(args) -> int:
    """Surveille les clés USB."""
    print_header("🔌 SURVEILLANCE USB")
    
    from mageni_core.monitoring.usb_monitor import USBMonitor
    from mageni_core.engine.scanner import Scanner
    
    scanner = create_scanner()
    
    def on_connect(path):
        print_success(f"Clé USB détectée : {path}")
        print_info(f"Analyse automatique en cours...")
        try:
            results = scanner.custom_scan(path)
            threats = [r for r in results if r.verdict != Verdict.CLEAN]
            if threats:
                print_warning(f"{len(threats)} menace(s) sur {path}")
            else:
                print_success(f"Aucune menace sur {path}")
        except Exception as e:
            print_error(f"Erreur : {e}")
    
    def on_disconnect(path):
        print_info(f"Clé retirée : {path}")
    
    monitor = USBMonitor(on_connect=on_connect, on_disconnect=on_disconnect)
    monitor.start()
    
    print_info("Surveillance active. Appuyez sur Ctrl+C pour quitter.")
    print()
    
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print()
        print_info("Arrêt de la surveillance...")
        monitor.stop()
        print_success("Surveillance arrêtée")
    
    return 0


# ============================================================================
# PARSER ARGUMENTS
# ============================================================================

def build_parser() -> argparse.ArgumentParser:
    """Construit le parser d'arguments."""
    parser = argparse.ArgumentParser(
        prog="mageni",
        description="🛡️  Mageni Antivirus - Protection professionnelle",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  python mageni.py scan quick
  python mageni.py scan full
  python mageni.py scan path C:\\Users\\Public
  python mageni.py quarantine list
  python mageni.py quarantine restore abc12345
  python mageni.py history --limit 10
  python mageni.py stats
  python mageni.py report
  python mageni.py report --scan-id 5
  python mageni.py update signatures
  python mageni.py update rules --file ./rules.json
  python mageni.py monitor usb
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Commandes')
    
    # ---- scan ----
    scan_parser = subparsers.add_parser('scan', help='Analyses')
    scan_sub = scan_parser.add_subparsers(dest='scan_command')
    
    scan_sub.add_parser('quick', help='Analyse rapide')
    scan_sub.add_parser('full', help='Analyse complète')
    
    path_parser = scan_sub.add_parser('path', help='Analyse personnalisée')
    path_parser.add_argument('path', help='Chemin du fichier ou dossier')
    
    # ---- quarantine ----
    q_parser = subparsers.add_parser('quarantine', help='Gestion de la quarantaine')
    q_sub = q_parser.add_subparsers(dest='q_command')
    
    q_list = q_sub.add_parser('list', help='Lister')
    q_list.add_argument('--all', action='store_true',
                         help='Inclure les restaurés')
    
    q_restore = q_sub.add_parser('restore', help='Restaurer')
    q_restore.add_argument('id', help='ID de quarantaine')
    q_restore.add_argument('--output', '-o', help='Chemin de restauration')
    
    q_delete = q_sub.add_parser('delete', help='Supprimer définitivement')
    q_delete.add_argument('id', help='ID de quarantaine')

        # ---- remove ----
    remove_parser = subparsers.add_parser('remove', help='Supprimer un fichier de façon sécurisée')
    remove_parser.add_argument('path', help='Chemin du fichier à supprimer')
    remove_parser.add_argument(
        '--method', '-m',
        choices=['FAST', 'SECURE', 'PARANOID'],
        default='SECURE',
        help='Méthode de suppression (défaut : SECURE)'
    )
    remove_parser.add_argument(
        '--force', '-f',
        action='store_true',
        help='Ne pas demander de confirmation'
    )
    
    # ---- history ----
    history_parser = subparsers.add_parser('history', help='Historique')
    history_parser.add_argument('--limit', '-n', type=int, default=20)
    
    # ---- report ----
    report_parser = subparsers.add_parser('report', help='Rapports')
    report_parser.add_argument('--scan-id', type=int, help='ID du scan')
    
    # ---- stats ----
    subparsers.add_parser('stats', help='Statistiques')
    
    # ---- update ----
    update_parser = subparsers.add_parser('update', help='Mises à jour')
    update_sub = update_parser.add_subparsers(dest='update_command')
    
    sig_parser = update_sub.add_parser('signatures', help='Signatures')
    sig_parser.add_argument('--url', help='URL personnalisée')
    sig_parser.add_argument('--file', help='Fichier local')
    
    rules_parser = update_sub.add_parser('rules', help='Règles')
    rules_parser.add_argument('--url', help='URL personnalisée')
    rules_parser.add_argument('--file', help='Fichier local')
    
    # ---- monitor ----
    monitor_parser = subparsers.add_parser('monitor', help='Surveillance')
    monitor_sub = monitor_parser.add_subparsers(dest='monitor_command')
    monitor_sub.add_parser('usb', help='Clés USB')
    monitor_sub.add_parser('realtime', help='Protection temps réel')

        # ---- gui ----
    subparsers.add_parser('gui', help='Lancer l\'interface graphique')
    
    return parser

def cmd_monitor_realtime(args) -> int:
    """Protection temps réel."""
    print_header("🛡️  PROTECTION TEMPS RÉEL")
    
    from mageni_core.monitoring.realtime_protector import RealtimeProtector
    from mageni_core.protection.quarantine import QuarantineManager
    
    scanner = create_scanner()
    qm = QuarantineManager()
    
    def on_threat(filepath, result):
        print()
        print_error(f"MENACE : {filepath}")
        print_info(f"Verdict : {result.verdict.value} | Score : {result.score}")
        try:
            resp = input(colored(
                "  Mettre en quarantaine ? [O/n] : ", Color.YELLOW
            )).strip().lower()
            if resp in ('', 'o', 'oui', 'y', 'yes'):
                if result.threats:
                    qid = qm.quarantine_file(filepath, result.threats[0])
                    if qid:
                        print_success(f"Quarantaine : {qid[:8]}...")
        except (KeyboardInterrupt, EOFError):
            pass
    
    protector = RealtimeProtector(scanner=scanner, on_threat=on_threat)
    
    if not protector.start():
        print_error("Impossible de démarrer la protection temps réel")
        return 1
    
    print_info("Protection active. Ctrl+C pour quitter.")
    print_info(f"Dossiers surveillés : {len(protector.get_watched_paths())}")
    for p in protector.get_watched_paths():
        print(f"   • {p}")
    print()
    
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        print()
        print_info("Arrêt...")
        protector.stop()
        stats = protector.get_statistics()
        print_success(f"Fichiers scannés : {stats['files_scanned']}")
        print_success(f"Menaces : {stats['threats_found']}")
    
    return 0

def cmd_remove(args) -> int:
        """Suppression sécurisée d'un fichier."""
        print_header(f"🗑️  SUPPRESSION SÉCURISÉE ({args.method})")
        
        path = args.path
        
        if not os.path.exists(path):
            print_error(f"Fichier introuvable : {path}")
            return 1
        
        # Confirmation
        if not args.force:
            try:
                resp = input(colored(
                    f"⚠️  Supprimer DÉFINITIVEMENT {path} ({args.method}) ? [o/N] : ",
                    Color.RED
                )).strip().lower()
                if resp not in ('o', 'oui', 'y', 'yes'):
                    print_info("Annulé")
                    return 0
            except (KeyboardInterrupt, EOFError):
                return 1
        
        from mageni_core.protection.remover import SecureRemover
        
        remover = SecureRemover()
        ok, msg = remover.remove(path, args.method)
        
        if ok:
            print_success(f"Supprimé : {msg}")
            stats = remover.get_statistics()
            print_info(f"Fichiers supprimés : {stats['files_removed']}")
            print_info(f"Octets écrasés : {stats['mb_overwritten']} Mo")
            return 0
        else:
            print_error(f"Échec : {msg}")
            return 1


# ============================================================================
# MAIN
# ============================================================================

def main() -> int:
    """Point d'entrée principal."""
    parser = build_parser()
    args = parser.parse_args()
    
    # Pas de commande : affiche la bannière et l'aide
    if not args.command:
        print(BANNER)
        parser.print_help()
        return 0
    
    # Affiche la bannière
    print(BANNER)
    
    # Dispatch des commandes
    try:
        if args.command == 'scan':
            if args.scan_command == 'quick':
                return cmd_scan_quick(args)
            elif args.scan_command == 'full':
                return cmd_scan_full(args)
            elif args.scan_command == 'path':
                return cmd_scan_path(args)
            else:
                parser.parse_args(['scan', '--help'])
        
        elif args.command == 'quarantine':
            if args.q_command == 'list':
                return cmd_quarantine_list(args)
            elif args.q_command == 'restore':
                return cmd_quarantine_restore(args)
            elif args.q_command == 'delete':
                return cmd_quarantine_delete(args)

        elif args.command == 'remove':
            return cmd_remove(args)
        
        elif args.command == 'history':
            return cmd_history(args)
        
        elif args.command == 'report':
            return cmd_report(args)
        
        elif args.command == 'stats':
            return cmd_stats(args)
        
        elif args.command == 'update':
            if args.update_command == 'signatures':
                return cmd_update_signatures(args)
            elif args.update_command == 'rules':
                return cmd_update_rules(args)
        
        elif args.command == 'monitor':
            if args.monitor_command == 'usb':
                return cmd_monitor_usb(args)
            elif args.monitor_command == 'realtime':
                return cmd_monitor_realtime(args)

        elif args.command == 'gui':
            from mageni_gui.app import run_app
            run_app()
            return 0
    
    except KeyboardInterrupt:
        print()
        print_warning("Interrompu par l'utilisateur")
        return 130
    except Exception as e:
        print_error(f"Erreur : {e}")
        logger.exception("Erreur dans le CLI")
        return 1
    
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
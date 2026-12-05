"""
Point d'entrée pour l'interface graphique Mageni.

Usage :
    python mageni_gui.py
"""

import sys
import os
import traceback

# Ajoute la racine au PYTHONPATH
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


# ============================================================================
# VERROU D'INSTANCE UNIQUE
# ============================================================================

LOCK_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "data", ".mageni.lock")


def safe_pause(message: str = "Appuyez sur Entrée pour fermer..."):
    """
    Fait une pause qui fonctionne même sans console (cas du .exe).
    
    Args:
        message: Message à afficher
    """
    try:
        # Essaie d'utiliser stdin
        if sys.stdin and sys.stdin.isatty():
            input(message)
            return
    except Exception:
        pass
    
    # Sinon : affiche une popup Tkinter
    try:
        import tkinter as tk
        from tkinter import messagebox
        
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo("Mageni", message)
        root.destroy()
    except Exception:
        pass


def is_already_running() -> bool:
    """
    Vérifie si Mageni tourne déjà via un fichier de verrou.
    
    Returns:
        True si une autre instance est active
    """
    os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
    
    if not os.path.exists(LOCK_FILE):
        return False
    
    try:
        with open(LOCK_FILE, 'r') as f:
            pid = int(f.read().strip())
    except (ValueError, IOError):
        return False
    
    try:
        import psutil
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                name = proc.name().lower()
                if 'python' in name or 'mageni' in name:
                    return True
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    except ImportError:
        pass
    
    try:
        os.remove(LOCK_FILE)
    except OSError:
        pass
    return False


def write_lock():
    """Écrit le PID actuel dans le verrou."""
    try:
        with open(LOCK_FILE, 'w') as f:
            f.write(str(os.getpid()))
    except IOError:
        pass


def release_lock():
    """Supprime le verrou à la fermeture."""
    try:
        if os.path.exists(LOCK_FILE):
            os.remove(LOCK_FILE)
    except OSError:
        pass


def show_already_running_message():
    """Affiche un message d'erreur (popup ou console)."""
    msg = (
        "Mageni Antivirus tourne déjà.\n\n"
        "Vérifiez :\n"
        "  • La barre des tâches\n"
        "  • L'icône systray (près de l'horloge)\n\n"
        "Si Mageni ne répond plus :\n"
        "  1. Gestionnaire des tâches (Ctrl+Maj+Échap)\n"
        "  2. Terminez les processus 'Mageni.exe'\n"
        "  3. Relancez Mageni"
    )
    
    try:
        import tkinter as tk
        from tkinter import messagebox
        
        root = tk.Tk()
        root.withdraw()
        
        # Icône de la popup
        try:
            if os.path.exists("icon.ico"):
                root.iconbitmap(default="icon.ico")
        except Exception:
            pass
        
        messagebox.showwarning("Mageni tourne déjà", msg)
        root.destroy()
        return
    except Exception:
        pass
    
    # Sinon, console
    print("\n" + "=" * 60)
    print("⚠️  MAGENI TOURNE DÉJÀ")
    print("=" * 60)
    print(msg)
    print("=" * 60 + "\n")


def show_error_message(error_msg: str, trace: str = ""):
    """Affiche une erreur (popup ou console)."""
    full_msg = f"Erreur au lancement :\n\n{error_msg}"
    
    # Essaie la popup
    try:
        import tkinter as tk
        from tkinter import messagebox
        
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Erreur Mageni", full_msg)
        root.destroy()
        return
    except Exception:
        pass
    
    # Sinon, console
    print(f"\n❌ {full_msg}\n")
    if trace:
        print(trace)


def main():
    """Lance l'application GUI."""
    # ⚠️ FORCE LE CWD au dossier de l'app (CRUCIAL pour que tous les chemins
    # relatifs soient résolus par rapport à l'exe et non au dossier de lancement)
    if getattr(sys, 'frozen', False):
        # Mode .exe
        app_dir = os.path.dirname(sys.executable)
    else:
        # Mode dev
        app_dir = os.path.dirname(os.path.abspath(__file__))
    
    try:
        os.chdir(app_dir)
        print(f"[MAIN] CWD = {os.getcwd()}", file=sys.stderr)
    except Exception as e:
        print(f"[MAIN] Erreur chdir : {e}", file=sys.stderr)
    
    # Vérifie les instances
    if is_already_running():
        show_already_running_message()
        return 1
    
    write_lock()
    
    try:
        from mageni_gui.app import run_app
        run_app()
        return 0
    except Exception as e:
        error_trace = traceback.format_exc()
        show_error_message(str(e), error_trace)
        return 1
    finally:
        release_lock()


if __name__ == "__main__":
    sys.exit(main())
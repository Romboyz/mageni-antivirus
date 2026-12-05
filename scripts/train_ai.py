"""
Script d'entraînement de l'IA locale.

Génère un dataset synthétique puis entraîne le modèle.
"""

import sys
import os
import tempfile
import shutil
import random

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mageni_core.engine.ai_detector import AIDetector


def generate_synthetic_dataset():
    """Génère un dataset synthétique."""
    print("📊 Génération du dataset...\n")
    
    temp_dir = tempfile.mkdtemp(prefix="mageni_dataset_")
    malware_dir = os.path.join(temp_dir, "malware")
    clean_dir = os.path.join(temp_dir, "clean")
    os.makedirs(malware_dir)
    os.makedirs(clean_dir)
    
    malware_templates = [
        lambda: b"MZ" + os.urandom(5000),
        lambda: b"powershell.exe -enc " + b"SGVsbG8=" * 10,
        lambda: b"cmd.exe /c " + b"reg add HKEY_LOCAL_MACHINE" * 20,
        lambda: b"http://evil.com/malware.exe " * 30,
        lambda: os.urandom(2048),
        lambda: b"WScript.Shell" * 50,
        lambda: b"CreateRemoteThread VirtualAlloc WriteProcessMemory " * 20,
        lambda: b"connect 192.168.1.1:1337 " * 40,
        lambda: (b"MZ" + os.urandom(1000) + b"powershell -enc " + os.urandom(500)),
        lambda: os.urandom(3000) + b"cmd.exe /c del " * 20,
    ]
    
    malware_files = []
    for i in range(100):
        content = random.choice(malware_templates)()
        ext = random.choice([".exe", ".dll", ".scr", ".ps1", ".vbs", ".bat"])
        path = os.path.join(malware_dir, f"malware_{i}{ext}")
        with open(path, 'wb') as f:
            f.write(content)
        malware_files.append(path)
    
    print(f"   {len(malware_files)} malwares générés")
    
    clean_templates = [
        lambda: b"Hello world, this is a normal file. " * 50,
        lambda: b"def main():\n    print('Hello')\n    return 0\n" * 30,
        lambda: b'{"key": "value", "number": 42}' * 30,
        lambda: b"name,age,city\nAlice,30,Paris\nBob,25,Lyon\n" * 40,
        lambda: b"<html><body><h1>Title</h1></body></html>" * 30,
        lambda: b"2025-01-01 INFO: Starting\n2025-01-01 INFO: Ready\n" * 40,
        lambda: b"# Title\n\nSome **bold** text.\n" * 40,
        lambda: b"# Config\nport=8080\nhost=localhost\n" * 30,
        lambda: b"/* comment */\n// comment\n" * 40,
        lambda: b"Lorem ipsum dolor sit amet. " * 50,
    ]
    
    clean_files = []
    for i in range(100):
        content = random.choice(clean_templates)()
        ext = random.choice([".txt", ".py", ".json", ".csv", ".html", ".log", ".md"])
        path = os.path.join(clean_dir, f"clean_{i}{ext}")
        with open(path, 'wb') as f:
            f.write(content)
        clean_files.append(path)
    
    print(f"   {len(clean_files)} fichiers sains générés\n")
    return temp_dir, malware_files, clean_files


def main():
    print("\n" + "="*60)
    print("🎓 ENTRAÎNEMENT DE L'IA MAGENI")
    print("="*60 + "\n")
    
    temp_dir, mal_files, clean_files = generate_synthetic_dataset()
    
    print("🧠 Entraînement...")
    detector = AIDetector()
    
    if not detector.is_available():
        print("\n❌ Installe scikit-learn : pip install scikit-learn numpy")
        shutil.rmtree(temp_dir, ignore_errors=True)
        return 1
    
    success = detector.train(mal_files, clean_files)
    shutil.rmtree(temp_dir, ignore_errors=True)
    
    if success:
        print("\n✅ Entraînement réussi !")
        print(f"   Modèle : {detector.model_path}")
        return 0
    else:
        print("\n❌ Échec")
        return 1


if __name__ == "__main__":
    sys.exit(main())
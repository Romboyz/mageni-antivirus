@echo off
echo ============================================
echo  Build Mageni Antivirus
echo ============================================
echo.

REM Active le venv
call venv\Scripts\activate.bat
if errorlevel 1 (
    echo ERREUR : Impossible d'activer le venv
    pause
    exit /b 1
)

echo [0/8] Verification des dependances...
python -c "import sklearn, numpy, scipy" >nul 2>&1
if errorlevel 1 (
    echo ERREUR : scikit-learn/numpy/scipy non installes
    pause
    exit /b 1
)

python -c "import PyInstaller" >nul 2>&1
if errorlevel 1 (
    echo ERREUR : PyInstaller non installe dans le venv
    pause
    exit /b 1
)
echo    Dependances OK

echo [1/8] Fermeture des instances en cours...
taskkill /F /IM Mageni.exe 2>nul
timeout /t 2 /nobreak >nul

echo [2/8] Nettoyage...
if exist dist rmdir /s /q dist
if exist build rmdir /s /q build

echo [3/8] Build PyInstaller (peut prendre 10-15 min)...
python -m PyInstaller build.spec --clean --noconfirm
if errorlevel 1 (
    echo ERREUR lors du build
    pause
    exit /b 1
)

echo [4/8] Creation des dossiers data...
mkdir dist\Mageni\data 2>nul
mkdir dist\Mageni\data\signatures 2>nul
mkdir dist\Mageni\data\rules 2>nul
mkdir dist\Mageni\data\logs 2>nul
mkdir dist\Mageni\data\quarantine 2>nul
mkdir dist\Mageni\data\models 2>nul

echo [5/8] Copie des donnees...
if exist data\signatures\malware_signatures.txt (
    copy data\signatures\malware_signatures.txt dist\Mageni\data\signatures\ >nul
)
if exist data\rules\heuristic_rules.json (
    copy data\rules\heuristic_rules.json dist\Mageni\data\rules\ >nul
)
if exist data\models\ai_model.pkl (
    copy data\models\ai_model.pkl dist\Mageni\data\models\ >nul
)

echo [6/8] Copie de l'icone...
if exist icon.ico (
    copy icon.ico dist\Mageni\ >nul
)

echo [7/8] Nettoyage des caches Python...
if exist dist\Mageni\_internal\__pycache__ (
    rmdir /s /q dist\Mageni\_internal\__pycache__
)

echo [8/8] Termine !
echo.
echo ============================================
echo  Build termine avec succes !
echo ============================================
echo.
echo L'executable est dans : dist\Mageni\Mageni.exe
dir dist\Mageni\Mageni.exe | findstr Mageni
echo.
pause
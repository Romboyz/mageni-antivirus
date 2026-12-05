@echo off
echo ============================================
echo  Build Mageni pour EXPOSITION (one-file)
echo ============================================

call venv\Scripts\activate.bat

echo [1/3] Nettoyage...
if exist dist_expo rmdir /s /q dist_expo
if exist build rmdir /s /q build

echo [2/3] Build one-file...
python -m PyInstaller build_onefile.spec --clean --noconfirm --distpath dist_expo

if errorlevel 1 (
    echo ERREUR
    pause
    exit /b 1
)

echo [3/3] Termine !
echo.
echo Fichier : dist_expo\Mageni.exe
dir dist_expo\Mageni.exe
pause
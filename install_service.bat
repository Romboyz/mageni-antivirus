@echo off
echo ============================================
echo  Installation du service Mageni
echo ============================================
echo.

REM Vérifie les droits admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo ERREUR : Ce script doit etre lance en ADMINISTRATEUR
    echo Clic droit -^> Executer en tant qu'administrateur
    pause
    exit /b 1
)

REM Vérifie que Python est dans le PATH
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo ERREUR : Python n'est pas dans le PATH
    pause
    exit /b 1
)

echo [1/4] Arret du service s'il existe deja...
python mageni_service.py stop 2>nul
python mageni_service.py remove 2>nul

echo [2/4] Installation du service...
python mageni_service.py install
if %errorlevel% neq 0 (
    echo ERREUR lors de l'installation
    pause
    exit /b 1
)

echo [3/4] Configuration en demarrage automatique...
sc config MageniService start= auto
if %errorlevel% neq 0 (
    echo ERREUR lors de la configuration
    pause
    exit /b 1
)

echo [4/4] Demarrage du service...
python mageni_service.py start
if %errorlevel% neq 0 (
    echo ERREUR lors du demarrage
    pause
    exit /b 1
)

echo.
echo ============================================
echo  Service Mageni installe et demarre !
echo ============================================
echo.
echo Verification :
sc query MageniService
echo.
pause
@echo off
echo ============================================
echo  Desinstallation du service Mageni
echo ============================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo ERREUR : Ce script doit etre lance en ADMINISTRATEUR
    pause
    exit /b 1
)

echo [1/2] Arret du service...
python mageni_service.py stop 2>nul

echo [2/2] Suppression du service...
python mageni_service.py remove 2>nul

echo.
echo ============================================
echo  Service Mageni desinstalle
echo ============================================
echo.
pause
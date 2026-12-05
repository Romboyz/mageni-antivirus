# Script pour créer un raccourci sur le bureau
$WshShell = New-Object -ComObject WScript.Shell
$Desktop = [System.Environment]::GetFolderPath('Desktop')

$ExePath = "C:\Users\rommel\desktop\MageniAntivirus\dist\Mageni\Mageni.exe"
$WorkDir = "C:\Users\rommel\desktop\MageniAntivirus\dist\Mageni"

$Shortcut = $WshShell.CreateShortcut("$Desktop\Mageni Antivirus.lnk")
$Shortcut.TargetPath = $ExePath
$Shortcut.WorkingDirectory = $WorkDir
$Shortcut.Description = "Mageni Antivirus"
$Shortcut.Save()

Write-Host "✅ Raccourci créé" -ForegroundColor Green
rule Test_Double_Extension
{
    meta:
        description = "Détecte les fichiers avec double extension .pdf.exe"
        severity = "HIGH"
    strings:
        $pdf_ext = ".pdf.exe" ascii nocase
        $jpg_ext = ".jpg.exe" ascii nocase
    condition:
        any of them
}

rule Test_PowerShell_Obfuscated
{
    meta:
        description = "Détecte les commandes PowerShell obfusquées"
        severity = "CRITICAL"
    strings:
        $ps_enc = "powershell -enc" ascii nocase
        $ps_iex = "Invoke-Expression" ascii nocase
        $ps_dl = "DownloadString" ascii nocase
    condition:
        any of them
}

rule Test_MZ_Header
{
    meta:
        description = "Détecte un en-tête PE (MZ)"
        severity = "LOW"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}
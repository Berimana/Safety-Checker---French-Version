# Fabrique l'installateur Windows de Safety Checker.
# Prérequis : Python 3.10+ de python.org (cochez « Add to PATH »),
#             Inno Setup 6.3 ou plus récent (https://jrsoftware.org/isinfo.php),
#             une connexion Internet (téléchargement d'ExifTool, 7-Zip et des infos ClamAV).
# À lancer depuis le dossier du projet :
#   powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

python -m venv .venv-build
.\.venv-build\Scripts\python -m pip install --upgrade pip
.\.venv-build\Scripts\pip install -r requirements.txt pyinstaller pytest
.\.venv-build\Scripts\python -m pytest tests -q
.\.venv-build\Scripts\python packaging\fetch_tools.py windows
.\.venv-build\Scripts\pyinstaller packaging\safety_checker.spec --noconfirm

$iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
if (-not $iscc) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
if (-not (Test-Path $iscc)) { throw "Inno Setup 6 introuvable : installez-le depuis https://jrsoftware.org/isinfo.php" }
& $iscc packaging\windows_installer.iss
Write-Host "`nInstallateur prêt : dist\SafetyChecker-Installation-*.exe"

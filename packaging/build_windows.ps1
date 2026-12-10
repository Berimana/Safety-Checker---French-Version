# Fabrique Safety Checker pour Windows.
# Prérequis : Python 3.10+ de python.org (cochez « Add to PATH »),
#             Inno Setup 6 (https://jrsoftware.org/isinfo.php) pour l'installateur.
# À lancer depuis le dossier du projet :
#   powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

python -m venv .venv-build
.\.venv-build\Scripts\python -m pip install --upgrade pip
.\.venv-build\Scripts\pip install -r requirements.txt pyinstaller
.\.venv-build\Scripts\python tests\test_samples.py
.\.venv-build\Scripts\pyinstaller packaging\safety_checker.spec --noconfirm

$iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
if (-not $iscc) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
if (Test-Path $iscc) {
    & $iscc packaging\windows_installer.iss
    Write-Host "`nInstallateur prêt : dist\SafetyChecker-Installation-*.exe"
} else {
    Write-Host "`nInno Setup introuvable : le programme est dans dist\SafetyChecker\ (pas d'installateur)."
    Write-Host "Lancez dist\SafetyChecker\SafetyChecker.exe --install-menu pour ajouter l'entrée du clic droit."
}

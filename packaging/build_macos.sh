#!/bin/bash
# Fabrique l'installateur macOS de Safety Checker : SafetyChecker-<version>-macOS.pkg
#
# Le .pkg demande le mot de passe administrateur une seule fois, installe l'application
# (avec ExifTool et 7-Zip intégrés), puis son script « postinstall » installe et configure
# l'antivirus ClamAV et ajoute l'entrée du clic droit.
#
# Prérequis : Python 3.10+ AVEC Tkinter (installateur de python.org, ou
#             brew install python@3.12 python-tk@3.12), et une connexion Internet.
# À lancer depuis le dossier du projet :   bash packaging/build_macos.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
"$PY" -c "import tkinter" || { echo "Ce Python n'a pas Tkinter. Installez python-tk (voir ci-dessus)."; exit 1; }

"$PY" -m venv .venv-build
./.venv-build/bin/pip install --upgrade pip
./.venv-build/bin/pip install -r requirements.txt pyinstaller pytest
./.venv-build/bin/python -m pytest tests -q
./.venv-build/bin/python packaging/fetch_tools.py macos
./.venv-build/bin/pyinstaller packaging/safety_checker.spec --noconfirm

APP="dist/Safety Checker.app"
# signature « ad hoc » de tout le paquet (obligatoire sur les Mac Apple Silicon)
codesign --force --deep --sign - "$APP"

VERSION=$(./.venv-build/bin/python -c "import safety_checker; print(safety_checker.__version__)")
PKG_VERSION="${VERSION%%-*}"
WORK=$(mktemp -d)
mkdir -p "$WORK/root/Applications" "$WORK/scripts"
cp -R "$APP" "$WORK/root/Applications/"
cp packaging/macos/postinstall "$WORK/scripts/postinstall"
cp third_party/macos/clamav.env "$WORK/scripts/clamav.env"
chmod 755 "$WORK/scripts/postinstall"

# l'application doit toujours aller dans /Applications (pas de « relocalisation »)
pkgbuild --analyze --root "$WORK/root" "$WORK/component.plist"
plutil -replace 0.BundleIsRelocatable -bool false "$WORK/component.plist"

pkgbuild --root "$WORK/root" --component-plist "$WORK/component.plist" \
         --scripts "$WORK/scripts" --identifier org.safetychecker.app \
         --version "$PKG_VERSION" --install-location / "$WORK/SafetyChecker-component.pkg"
productbuild --package "$WORK/SafetyChecker-component.pkg" \
             --identifier org.safetychecker.installer --version "$PKG_VERSION" \
             "dist/SafetyChecker-$VERSION-macOS.pkg"
rm -rf "$WORK"
echo
echo "Prêt : dist/SafetyChecker-$VERSION-macOS.pkg"
echo "Double-cliquez dessus : l'installation demande le mot de passe du Mac une seule fois."

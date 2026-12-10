#!/bin/bash
# Fabrique « Safety Checker.app » et un fichier .dmg pour macOS.
# Prérequis : Python 3.10+ AVEC Tkinter. L'installateur de python.org l'inclut ;
# avec Homebrew :  brew install python@3.12 python-tk@3.12
# À lancer depuis le dossier du projet :   bash packaging/build_macos.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
"$PY" -c "import tkinter" || { echo "Ce Python n'a pas Tkinter. Installez python-tk (voir ci-dessus)."; exit 1; }

"$PY" -m venv .venv-build
./.venv-build/bin/pip install --upgrade pip
./.venv-build/bin/pip install -r requirements.txt pyinstaller
./.venv-build/bin/python tests/test_samples.py
./.venv-build/bin/pyinstaller packaging/safety_checker.spec --noconfirm

VERSION=$(./.venv-build/bin/python -c "import safety_checker; print(safety_checker.__version__)")
rm -f "dist/SafetyChecker-$VERSION-macOS.dmg"
STAGE=$(mktemp -d)
cp -R "dist/Safety Checker.app" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "Safety Checker" -srcfolder "$STAGE" -ov -format UDZO \
    "dist/SafetyChecker-$VERSION-macOS.dmg"
rm -rf "$STAGE"
echo
echo "Prêt : dist/SafetyChecker-$VERSION-macOS.dmg"
echo "Ouvrez-le, glissez Safety Checker dans Applications, lancez-le une fois et cliquez"
echo "sur « Ajouter au menu du clic droit »."

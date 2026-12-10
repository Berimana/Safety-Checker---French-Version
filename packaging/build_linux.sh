#!/bin/bash
# Fabrique Safety Checker pour Linux et l'emballe avec un script d'installation.
# Prérequis : Python 3.10+ avec Tkinter (Debian/Ubuntu : sudo apt install python3-venv python3-tk)
# À lancer depuis le dossier du projet :   bash packaging/build_linux.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
"$PY" -c "import tkinter" || { echo "Ce Python n'a pas Tkinter : sudo apt install python3-tk"; exit 1; }

"$PY" -m venv .venv-build
./.venv-build/bin/pip install --upgrade pip
./.venv-build/bin/pip install -r requirements.txt pyinstaller
./.venv-build/bin/python tests/test_samples.py
./.venv-build/bin/pyinstaller packaging/safety_checker.spec --noconfirm

VERSION=$(./.venv-build/bin/python -c "import safety_checker; print(safety_checker.__version__)")
cp packaging/install_linux.sh dist/safety-checker/install.sh
chmod +x dist/safety-checker/install.sh
tar -C dist -czf "dist/SafetyChecker-$VERSION-linux-$(uname -m).tar.gz" safety-checker
echo
echo "Prêt : dist/SafetyChecker-$VERSION-linux-$(uname -m).tar.gz"
echo "Décompressez-le puis lancez ./safety-checker/install.sh"

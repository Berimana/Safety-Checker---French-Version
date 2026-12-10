#!/bin/bash
# Installe Safety Checker pour l'utilisateur actuel (sans droits root) :
#   ~/.local/opt/safety-checker      le programme
#   ~/.local/bin/safety-checker      la commande
#   entrées du clic droit            Fichiers (GNOME), Nemo, Caja, Dolphin, Thunar
# Installer :  ./install.sh          Désinstaller :  ./install.sh --uninstall
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.local/opt/safety-checker"
BIN="$HOME/.local/bin/safety-checker"

if [ "${1:-}" = "--uninstall" ]; then
    [ -x "$DEST/safety-checker" ] && "$DEST/safety-checker" --uninstall-menu || true
    rm -rf "$DEST" "$BIN"
    echo "Safety Checker a été désinstallé."
    exit 0
fi

mkdir -p "$DEST" "$(dirname "$BIN")"
if [ "$SRC" != "$DEST" ]; then
    rm -rf "$DEST"
    cp -R "$SRC" "$DEST"
fi
ln -sf "$DEST/safety-checker" "$BIN"
"$DEST/safety-checker" --install-menu
echo
echo "Terminé. Faites un clic droit sur un fichier et choisissez « Analyser avec Safety Checker »"
echo "(dans Fichiers de GNOME, c'est dans « Scripts »). Vous pouvez aussi lancer : safety-checker"

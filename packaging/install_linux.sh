#!/bin/bash
# Installe Safety Checker et ses outils de protection.
#
#   ~/.local/opt/safety-checker      le programme (pour l'utilisateur actuel)
#   ~/.local/bin/safety-checker      la commande
#   entrées du clic droit            Fichiers (GNOME), Nemo, Caja, Dolphin, Thunar
#   ClamAV, 7-Zip, ExifTool          installés pour tout l'ordinateur avec le gestionnaire
#                                    de paquets (le mot de passe est demandé une seule fois)
#
# Installer :              ./install.sh
# Sans les outils :        ./install.sh --sans-outils
# Désinstaller :           ./install.sh --uninstall
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.local/opt/safety-checker"
BIN="$HOME/.local/bin/safety-checker"

if [ "${1:-}" = "--uninstall" ]; then
    [ -x "$DEST/safety-checker" ] && "$DEST/safety-checker" --uninstall-menu || true
    rm -rf "$DEST" "$BIN"
    echo "Safety Checker a été désinstallé (ClamAV, 7-Zip et ExifTool restent installés)."
    exit 0
fi

# --- administrateur : sudo dans un terminal, sinon fenêtre graphique pkexec ----------
if [ "$(id -u)" -eq 0 ]; then
    AS_ROOT=()
elif command -v sudo >/dev/null && [ -t 0 ]; then
    AS_ROOT=(sudo)
elif command -v pkexec >/dev/null; then
    AS_ROOT=(pkexec)
else
    AS_ROOT=(sudo)
fi
root() { "${AS_ROOT[@]}" "$@"; }

try_install() {   # installe le premier nom de paquet disponible parmi ceux proposés
    local manager
    read -r -a manager <<< "$1"; shift
    for pkg in "$@"; do
        if root "${manager[@]}" "$pkg" >/dev/null 2>&1; then
            echo "  ✓ $pkg"
            return 0
        fi
    done
    echo "  ✗ impossible d'installer : $*"
    return 1
}

install_tools() {
    echo "Installation des outils de protection (ClamAV, 7-Zip, ExifTool)..."
    echo "Votre mot de passe peut vous être demandé."
    if command -v apt-get >/dev/null; then
        root env DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
        local m="apt-get install -y -qq"
        try_install "$m" "clamav" || true
        try_install "$m" "clamav-freshclam" || true
        try_install "$m" "7zip" "p7zip-full" || true
        try_install "$m" "libimage-exiftool-perl" || true
    elif command -v dnf >/dev/null; then
        local m="dnf install -y -q"
        try_install "$m" "clamav" || true
        try_install "$m" "clamav-update" "clamav-freshclam" || true
        try_install "$m" "7zip" "p7zip" || true
        try_install "$m" "perl-Image-ExifTool" || true
    elif command -v pacman >/dev/null; then
        local m="pacman -S --needed --noconfirm"
        try_install "$m" "clamav" || true
        try_install "$m" "7zip" "p7zip" || true
        try_install "$m" "perl-image-exiftool" || true
    elif command -v zypper >/dev/null; then
        local m="zypper -n install"
        try_install "$m" "clamav" || true
        try_install "$m" "7zip" "p7zip-full" || true
        try_install "$m" "exiftool" "perl-Image-ExifTool" || true
    else
        echo "Gestionnaire de paquets non reconnu : installez ClamAV, 7-Zip et ExifTool vous-même."
        return 0
    fi

    # mise à jour automatique de la liste de virus
    local started=""
    if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
        for svc in clamav-freshclam freshclam freshclam.timer; do
            if root systemctl enable --now "$svc" >/dev/null 2>&1; then
                echo "  ✓ mise à jour automatique de la liste de virus ($svc)"
                started=1
                break
            fi
        done
    fi
    if [ -z "$started" ] && command -v freshclam >/dev/null; then
        echo "Téléchargement de la liste de virus (quelques minutes)..."
        root freshclam --quiet >/dev/null 2>&1 || echo "  la liste de virus sera téléchargée plus tard (connexion Internet nécessaire)"
    fi
}

if [ "${1:-}" != "--sans-outils" ]; then
    install_tools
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

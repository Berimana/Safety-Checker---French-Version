"""Recherche des programmes externes (ClamAV, ExifTool, 7-Zip...) sur chaque système.

Ordre de recherche :
  1. les outils intégrés à Safety Checker (dossier « tools » de l'application)
  2. le PATH
  3. les dossiers d'installation habituels (les applications lancées depuis le Finder
     ou l'Explorateur reçoivent un PATH très court)
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys


def _platform() -> str:
    if sys.platform.startswith("win"):
        return "win32"
    return "darwin" if sys.platform == "darwin" else "linux"


EXTRA_DIRS = {
    "darwin": ["/usr/local/clamav/bin", "/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"],
    "linux": ["/usr/bin", "/usr/local/bin", "/snap/bin"],
    "win32": [r"C:\Program Files\ClamAV", r"C:\Program Files (x86)\ClamAV",
              r"C:\Program Files\7-Zip", r"C:\Program Files\ExifTool",
              os.path.expandvars(r"%LOCALAPPDATA%\Programs\ExifTool")],
}


def bundled_dirs() -> list[str]:
    """Dossiers où l'installateur a placé les outils intégrés."""
    dirs = []
    meipass = getattr(sys, "_MEIPASS", None)  # application empaquetée par PyInstaller
    if meipass:
        dirs.append(os.path.join(meipass, "tools"))
    dirs.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "tools"))
    # depuis les sources, après « python packaging/fetch_tools.py »
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    plat = {"win32": "windows", "darwin": "macos"}.get(_platform())
    if plat:
        dirs.append(os.path.join(root, "third_party", plat, "tools"))
    return dirs


def find_tool(name: str) -> str | None:
    for d in bundled_dirs():
        for candidate in (os.path.join(d, name), os.path.join(d, name + ".exe"),
                          os.path.join(d, name, name), os.path.join(d, name, name + ".exe")):
            if os.path.isfile(candidate):
                return candidate
    found = shutil.which(name)
    if found:
        return found
    plat = _platform()
    for d in EXTRA_DIRS.get(plat, []):
        for candidate in (name, name + ".exe", f"{name}(-k).exe"):
            p = os.path.join(d, candidate)
            if os.path.isfile(p):
                return p
    if plat == "win32" and name == "MpCmdRun":
        p = os.path.expandvars(r"%ProgramFiles%\Windows Defender\MpCmdRun.exe")
        if os.path.isfile(p):
            return p
        latest = sorted(glob.glob(r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe"))
        return latest[-1] if latest else None
    return None


def tool_command(path: str) -> list[str]:
    """Commande pour lancer un outil : la version Perl d'ExifTool (macOS) passe par
    perl si le fichier n'est pas exécutable."""
    if path.lower().endswith(".exe") or os.access(path, os.X_OK):
        return [path]
    return ["perl", path]


def hidden_window_flags() -> dict:
    """Évite qu'une fenêtre noire de console apparaisse brièvement sous Windows."""
    if sys.platform.startswith("win"):
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}

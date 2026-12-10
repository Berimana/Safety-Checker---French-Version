"""Ajoute / retire « Analyser avec Safety Checker » dans le menu du clic droit.

- Windows : menu contextuel de l'Explorateur, fichiers et dossiers (par utilisateur, sans administrateur)
- macOS   : une Action rapide du Finder (« Services ») dans ~/Library/Services
- Linux   : Nautilus/Fichiers de GNOME, Nemo, Caja, Dolphin (KDE) et Thunar
"""

from __future__ import annotations

import os
import plistlib
import shlex
import shutil
import stat
import subprocess
import sys
import uuid

from . import APP_NAME, MENU_LABEL

HOME = os.path.expanduser("~")


# --------------------------------------------------------------------------- command

def _launcher_script() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "safety_checker_launcher.py")


def app_command() -> list[str]:
    """La commande qui démarre Safety Checker (application empaquetée ou dossier des sources)."""
    if getattr(sys, "frozen", False):
        return [sys.executable]
    python = os.path.abspath(sys.executable)
    if sys.platform.startswith("win"):
        pyw = os.path.join(os.path.dirname(python), "pythonw.exe")
        python = pyw if os.path.exists(pyw) else python
    return [python, _launcher_script()]


def mac_app_bundle() -> str | None:
    exe = sys.executable
    marker = ".app/Contents/MacOS/"
    if getattr(sys, "frozen", False) and marker in exe:
        return exe[: exe.index(marker) + 4]
    return None


# --------------------------------------------------------------------------- Windows

WIN_KEYS = [r"Software\Classes\*\shell\SafetyChecker",
            r"Software\Classes\Directory\shell\SafetyChecker"]


def _win_install() -> tuple[bool, str]:
    import winreg
    cmd = " ".join(f'"{c}"' for c in app_command()) + ' "%1"'
    icon = app_command()[0] if getattr(sys, "frozen", False) else ""
    for key in WIN_KEYS:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, MENU_LABEL)
            winreg.SetValueEx(k, "MUIVerb", 0, winreg.REG_SZ, MENU_LABEL)
            if icon:
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key + r"\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, cmd)
    return True, (f"« {MENU_LABEL} » a été ajouté au menu du clic droit. Sous Windows 11, il "
                  "apparaît dans « Afficher d'autres options ».")


def _win_uninstall() -> tuple[bool, str]:
    import winreg
    for key in WIN_KEYS:
        for sub in (key + r"\command", key):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except FileNotFoundError:
                pass
    return True, f"« {MENU_LABEL} » a été retiré du menu du clic droit."


def _win_installed() -> bool:
    import winreg
    # l'installateur (administrateur) écrit pour tout l'ordinateur ; le bouton de l'application
    # écrit pour l'utilisateur actuel
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            winreg.OpenKey(hive, WIN_KEYS[0] + r"\command").Close()
            return True
        except OSError:
            continue
    return False


# --------------------------------------------------------------------------- macOS

MAC_WORKFLOW = os.path.join(HOME, "Library", "Services", f"{MENU_LABEL}.workflow")


def _mac_shell_command() -> str:
    bundle = mac_app_bundle()
    if bundle:
        return f'open -n -a {shlex.quote(bundle)} --args "$@"'
    cmd = " ".join(shlex.quote(c) for c in app_command())
    return f'{cmd} "$@" >/dev/null 2>&1 &'


def _mac_install() -> tuple[bool, str]:
    contents = os.path.join(MAC_WORKFLOW, "Contents")
    os.makedirs(contents, exist_ok=True)
    info = {
        "NSServices": [{
            "NSBackgroundColorName": "background",
            "NSIconName": "NSActionTemplate",
            "NSMenuItem": {"default": MENU_LABEL},
            "NSMessage": "runWorkflowAsService",
            "NSRequiredContext": {"NSApplicationIdentifier": "com.apple.finder"},
            "NSSendFileTypes": ["public.item"],
        }]
    }
    with open(os.path.join(contents, "Info.plist"), "wb") as fh:
        plistlib.dump(info, fh)
    action_uuid, in_uuid, out_uuid = (str(uuid.uuid4()).upper() for _ in range(3))
    workflow = {
        "AMApplicationBuild": "523",
        "AMApplicationVersion": "2.10",
        "AMDocumentVersion": "2",
        "actions": [{
            "action": {
                "AMAccepts": {"Container": "List", "Optional": True, "Types": ["com.apple.cocoa.string"]},
                "AMActionVersion": "2.0.3",
                "AMApplication": ["Automator"],
                "AMParameterProperties": {"COMMAND_STRING": {}, "CheckedForUserDefaultShell": {},
                                          "inputMethod": {}, "shell": {}, "source": {}},
                "AMProvides": {"Container": "List", "Types": ["com.apple.cocoa.string"]},
                "ActionBundlePath": "/System/Library/Automator/Run Shell Script.action",
                "ActionName": "Run Shell Script",
                "ActionParameters": {
                    "COMMAND_STRING": _mac_shell_command(),
                    "CheckedForUserDefaultShell": True,
                    "inputMethod": 1,          # transmettre les fichiers sélectionnés en arguments
                    "shell": "/bin/zsh",
                    "source": "",
                },
                "BundleIdentifier": "com.apple.RunShellScript",
                "CFBundleVersion": "2.0.3",
                "CanShowSelectedItemsWhenRun": False,
                "CanShowWhenRun": True,
                "Category": ["AMCategoryUtilities"],
                "Class Name": "RunShellScriptAction",
                "InputUUID": in_uuid,
                "Keywords": ["Shell", "Script", "Command", "Run", "Unix"],
                "OutputUUID": out_uuid,
                "UUID": action_uuid,
                "UnlocalizedApplications": ["Automator"],
                "arguments": {},
                "isViewVisible": 1,
                "location": "309.000000:253.000000",
            },
            "isViewVisible": 1,
        }],
        "connectors": {},
        "workflowMetaData": {
            "serviceInputTypeIdentifier": "com.apple.Automator.fileSystemObject",
            "serviceOutputTypeIdentifier": "com.apple.Automator.nothing",
            "serviceProcessesInput": 0,
            "workflowTypeIdentifier": "com.apple.Automator.servicesMenu",
        },
    }
    with open(os.path.join(contents, "document.wflow"), "wb") as fh:
        plistlib.dump(workflow, fh)
    subprocess.run(["/System/Library/CoreServices/pbs", "-update"], capture_output=True)
    return True, (f"« {MENU_LABEL} » a été ajouté. Faites un clic droit sur un fichier dans le "
                  "Finder et regardez dans « Actions rapides » (ou « Services »). S'il n'apparaît "
                  "pas, activez-le dans Réglages Système > Clavier > Raccourcis clavier > Services.")


def _mac_uninstall() -> tuple[bool, str]:
    shutil.rmtree(MAC_WORKFLOW, ignore_errors=True)
    subprocess.run(["/System/Library/CoreServices/pbs", "-update"], capture_output=True)
    return True, f"« {MENU_LABEL} » a été retiré du Finder."


# --------------------------------------------------------------------------- Linux

def _linux_paths() -> dict[str, str]:
    data = os.environ.get("XDG_DATA_HOME") or os.path.join(HOME, ".local", "share")
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config")
    return {
        "nautilus": os.path.join(data, "nautilus", "scripts", MENU_LABEL),
        "caja": os.path.join(config, "caja", "scripts", MENU_LABEL),
        "nemo": os.path.join(data, "nemo", "actions", "safety-checker.nemo_action"),
        "dolphin": os.path.join(data, "kio", "servicemenus", "safety-checker.desktop"),
        "desktop": os.path.join(data, "applications", "safety-checker.desktop"),
        "thunar": os.path.join(config, "Thunar", "uca.xml"),
    }


def _desktop_exec() -> str:
    return " ".join('"' + c.replace('"', '\\"') + '"' for c in app_command())


def _write(path: str, text: str, executable: bool = False) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    if executable:
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


THUNAR_ACTION = """<action>
\t<icon>{icon}</icon>
\t<name>{label}</name>
\t<unique-id>safety-checker</unique-id>
\t<command>{cmd} %F</command>
\t<description>Vérifier les fichiers avant de les ouvrir</description>
\t<patterns>*</patterns>
\t<directories/><audio-files/><image-files/><other-files/><text-files/><video-files/>
</action>
"""


def _linux_icon() -> str:
    from . import asset_path
    return asset_path("icon.png") or "security-high"


def _linux_install() -> tuple[bool, str]:
    p = _linux_paths()
    icon = _linux_icon()
    cmd_sh = " ".join(shlex.quote(c) for c in app_command())
    script = f'#!/bin/sh\n# {MENU_LABEL}\nexec {cmd_sh} "$@"\n'
    _write(p["nautilus"], script, executable=True)
    _write(p["caja"], script, executable=True)
    exe = _desktop_exec()
    _write(p["nemo"], f"[Nemo Action]\nName={MENU_LABEL}\nComment=Vérifier les fichiers avant de les ouvrir\n"
                      f"Exec={exe} %F\nIcon-Name={icon}\nSelection=notnone\nExtensions=any;\n")
    _write(p["dolphin"], "[Desktop Entry]\nType=Service\nMimeType=all/all;inode/directory;\n"
                         "Actions=scan;\nX-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\n"
                         f"[Desktop Action scan]\nName={MENU_LABEL}\nIcon={icon}\nExec={exe} %F\n",
           executable=True)
    _write(p["desktop"], f"[Desktop Entry]\nType=Application\nName={APP_NAME}\n"
                         "Comment=Vérifier les fichiers avant de les ouvrir\n"
                         f"Exec={exe} %F\nIcon={icon}\nTerminal=false\nCategories=Utility;Security;\n"
                         "MimeType=application/octet-stream;application/pdf;application/zip;"
                         "text/plain;text/html;image/jpeg;image/png;message/rfc822;\n")
    # Thunar garde toutes les actions personnalisées dans un seul fichier XML : ajouter la nôtre si besoin
    if os.path.exists(p["thunar"]) or shutil.which("thunar"):
        xml = open(p["thunar"], encoding="utf-8").read() if os.path.exists(p["thunar"]) else \
            '<?xml version="1.0" encoding="UTF-8"?>\n<actions>\n</actions>\n'
        if "safety-checker" not in xml:
            xml = xml.replace("</actions>", THUNAR_ACTION.format(label=MENU_LABEL, cmd=cmd_sh, icon=icon) + "</actions>")
            _write(p["thunar"], xml)
    if shutil.which("update-desktop-database"):
        subprocess.run(["update-desktop-database", os.path.dirname(p["desktop"])], capture_output=True)
    return True, (f"« {MENU_LABEL} » a été ajouté au menu du clic droit de Fichiers (GNOME, "
                  "dans « Scripts »), Nemo, Caja, Dolphin et Thunar. Il faudra peut-être fermer "
                  "puis rouvrir le gestionnaire de fichiers.")


def _linux_uninstall() -> tuple[bool, str]:
    p = _linux_paths()
    for key in ("nautilus", "caja", "nemo", "dolphin", "desktop"):
        try:
            os.remove(p[key])
        except FileNotFoundError:
            pass
    if os.path.exists(p["thunar"]):
        xml = open(p["thunar"], encoding="utf-8").read()
        marker = xml.find("<unique-id>safety-checker</unique-id>")
        if marker != -1:
            start = xml.rfind("<action>", 0, marker)
            end = xml.find("</action>", marker) + len("</action>\n")
            _write(p["thunar"], xml[:start] + xml[end:])
    return True, f"« {MENU_LABEL} » a été retiré du menu du clic droit."


# --------------------------------------------------------------------------- public

def install_menu() -> tuple[bool, str]:
    try:
        if sys.platform.startswith("win"):
            return _win_install()
        if sys.platform == "darwin":
            return _mac_install()
        return _linux_install()
    except Exception as e:
        return False, f"Impossible d'ajouter l'entrée au menu : {e}"


def uninstall_menu() -> tuple[bool, str]:
    try:
        if sys.platform.startswith("win"):
            return _win_uninstall()
        if sys.platform == "darwin":
            return _mac_uninstall()
        return _linux_uninstall()
    except Exception as e:
        return False, f"Impossible de retirer l'entrée du menu : {e}"


def is_menu_installed() -> bool:
    try:
        if sys.platform.startswith("win"):
            return _win_installed()
        if sys.platform == "darwin":
            return os.path.exists(os.path.join(MAC_WORKFLOW, "Contents", "document.wflow"))
        return os.path.exists(_linux_paths()["nautilus"]) or os.path.exists(_linux_paths()["nemo"])
    except Exception:
        return False

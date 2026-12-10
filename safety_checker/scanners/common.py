"""Contrôles basés sur le nom du fichier et sur la cohérence entre son nom et son contenu.

Détecte les ruses classiques : « facture.pdf.exe », caractères cachés qui inversent
le texte, programmes renommés en photos, et types de fichiers dont les particuliers
n'ont presque jamais besoin.
"""

from __future__ import annotations

import re

from ..identify import DOCUMENT_EXTENSIONS, EXECUTABLE_FAMILIES, EXPECTED
from ..report import Level

SRC = "Contrôle du nom et du type"

# Types de scripts et de programmes presque uniquement utilisés par des pirates
# lorsqu'ils arrivent chez un particulier.
ATTACK_EXT = {
    "scr": "programme d'écran de veille", "pif": "ancien programme Windows",
    "hta": "programme HTML", "js": "programme JavaScript",
    "jse": "programme JavaScript codé", "vbs": "programme VBScript",
    "vbe": "programme VBScript codé", "wsf": "script Windows",
    "wsh": "réglages de script Windows", "cpl": "programme du Panneau de configuration",
    "msc": "console d'administration", "xll": "programme complémentaire Excel",
    "scf": "commande de l'Explorateur Windows", "settingcontent-ms": "raccourci de paramètres Windows",
    "library-ms": "fichier de bibliothèque Windows", "search-ms": "lien de recherche Windows",
    "iqy": "requête web Excel", "slk": "fichier de liaison Excel",
    "appref-ms": "référence d'installation d'application", "application": "installateur d'application",
}

# Programmes et installateurs ordinaires : sans danger si vous les avez téléchargés vous-même.
PROGRAM_EXT = {
    "exe": "programme Windows", "msi": "installateur Windows", "msix": "installateur Windows",
    "appx": "installateur Windows", "dll": "bibliothèque de programme Windows",
    "com": "programme Windows", "bat": "script de commandes Windows",
    "cmd": "script de commandes Windows", "ps1": "script PowerShell", "psm1": "script PowerShell",
    "vb": "script Visual Basic", "reg": "modification du registre Windows",
    "inf": "fichier d'installation Windows", "chm": "fichier d'aide Windows",
    "sh": "script shell", "command": "script Mac", "tool": "script Mac",
    "app": "application Mac", "pkg": "installateur Mac", "mpkg": "installateur Mac",
    "scpt": "AppleScript", "applescript": "AppleScript", "workflow": "processus Automator",
    "deb": "installateur Linux", "rpm": "installateur Linux", "run": "installateur Linux",
    "appimage": "programme Linux", "jar": "programme Java", "apk": "application Android",
    "py": "script Python", "pl": "script Perl", "lnk": "raccourci Windows",
}

DISK_IMAGE_EXT = {"iso", "img", "vhd", "vhdx"}

MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"}

IMAGE_FAMILIES = {"jpeg", "png", "gif", "bmp", "tiff", "webp", "ico", "heic"}

BIDI_CHARS = "‮‭‪‫‏‎⁦⁧⁨"


def _lower_first(s: str) -> str:
    return s[:1].lower() + s[1:]


def scan(ctx) -> None:
    name = ctx.name
    ext = ctx.ext
    parts = name.lower().rstrip(". ").split(".")

    # 1. Caractères invisibles qui inversent le texte : « photo‮gpj.exe » s'affiche « photoexe.jpg »
    if any(c in name for c in BIDI_CHARS):
        ctx.add(Level.DANGER, "Le nom du fichier cache son vrai type",
                "Le nom contient des caractères invisibles qui inversent le texte, pour "
                "qu'un programme ressemble à une photo ou à un document. Les vrais fichiers "
                "ne font jamais cela.",
                SRC, f"Nom (échappé) : {name.encode('unicode_escape').decode()}")

    # 2. Double extension : « facture.pdf.exe »
    risky_last = ext in ATTACK_EXT or ext in PROGRAM_EXT
    if len(parts) >= 3 and parts[-2] in DOCUMENT_EXTENSIONS and risky_last:
        ctx.add(Level.DANGER, f"Un programme déguisé en fichier .{parts[-2]}",
                f"Le nom se termine par « .{parts[-2]}.{ext} ». Il ressemble à un document, "
                f"mais le vrai type est la dernière partie : « .{ext} » ({_what(ext)}). "
                "C'est une ruse très courante pour faire lancer un virus.", SRC)

    # 3. Beaucoup d'espaces pour repousser la vraie extension hors de la vue
    if re.search(r"[ _　⠀]{6,}\.[a-z0-9]{2,5}$", name.lower()) and risky_last:
        ctx.add(Level.DANGER, "Le vrai type du fichier est caché",
                "Le nom contient de nombreux espaces avant la fin, pour que le vrai type "
                f"(.{ext}) n'apparaisse pas à l'écran.", SRC)

    # 4. Le nom ne correspond pas au contenu
    expected = EXPECTED.get(ext)
    fam = ctx.family
    kind = _lower_first(ctx.ftype.description)
    if fam in EXECUTABLE_FAMILIES and (ext in DOCUMENT_EXTENSIONS or (expected and fam not in expected)):
        ctx.add(Level.DANGER, f"Un programme qui se fait passer pour un fichier .{ext}",
                f"Le nom indique un fichier .{ext}, mais à l'intérieur c'est en réalité un "
                f"{kind}. L'ouvrir pourrait installer un virus.",
                SRC, f"Contenu détecté : {ctx.ftype.description}")
    elif expected and fam not in expected and fam not in ("empty",):
        if fam in IMAGE_FAMILIES and expected & IMAGE_FAMILIES:
            ctx.add(Level.INFO, "Le format de l'image ne correspond pas à son nom",
                    f"Le nom se termine par .{ext}, mais c'est en réalité une "
                    f"{kind}. C'est courant et sans danger.", SRC)
        elif fam in ("html", "svg") and ext in DOCUMENT_EXTENSIONS:
            ctx.add(Level.WARNING, f"Une page web qui se fait passer pour un fichier .{ext}",
                    f"Le nom indique .{ext}, mais le contenu est une {kind}, qui peut "
                    "contenir des liens ou du code. Les faux documents de ce genre servent "
                    "souvent à voler des mots de passe.", SRC)
        else:
            ctx.add(Level.NOTICE, "Le nom du fichier ne correspond pas à son contenu",
                    f"Le nom se termine par .{ext}, mais le contenu ressemble à : "
                    f"{kind}. Il a peut-être simplement été renommé, mais restez prudent.",
                    SRC, f"Contenu détecté : {ctx.ftype.description}")

    # 5. Types que les particuliers ne reçoivent presque jamais de façon légitime
    if ext in ATTACK_EXT and fam not in EXECUTABLE_FAMILIES:
        ctx.add(Level.DANGER, f"C'est un {ATTACK_EXT[ext]} (.{ext})",
                f"Les fichiers en .{ext} lancent des commandes sur votre ordinateur dès "
                "qu'on les ouvre. Quand ils arrivent par e-mail, par message ou par "
                "téléchargement, ils servent presque toujours à des attaques.", SRC)
    elif ext in PROGRAM_EXT and fam not in EXECUTABLE_FAMILIES:
        ctx.add(Level.WARNING, f"C'est un {PROGRAM_EXT[ext]} (.{ext})",
                "Ouvrir ce fichier le lance comme un programme, qui peut modifier votre "
                "ordinateur. Ne l'ouvrez que si vous l'avez volontairement téléchargé sur "
                "le site officiel d'un programme que vous connaissez.", SRC)
    elif ext in DISK_IMAGE_EXT and fam not in ("iso",):
        ctx.add(Level.WARNING, f"C'est une image disque (.{ext})",
                "Les images disque servent parfois à faire passer des programmes malgré "
                "les protections. Méfiez-vous si vous l'avez reçue par e-mail.", SRC)
    elif ext in MACRO_EXT:
        ctx.add(Level.NOTICE, "Ce type de document peut contenir des macros",
                f"Les fichiers en .{ext} peuvent contenir des macros (de petits programmes). "
                "Si le document vous demande « Activer le contenu » ou « Activer les "
                "macros », ne cliquez pas.", SRC)

    if fam == "empty":
        ctx.add(Level.NOTICE, "Le fichier est vide",
                "Ce fichier ne contient rien du tout. Il ne peut pas vous nuire, mais il est "
                "peut-être abîmé ou ce n'est pas ce que vous attendiez.", SRC)


def _what(ext: str) -> str:
    return ATTACK_EXT.get(ext) or PROGRAM_EXT.get(ext) or "un programme"

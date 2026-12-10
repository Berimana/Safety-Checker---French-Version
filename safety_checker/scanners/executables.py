"""Programmes, raccourcis, images disque et fichiers OneNote : ce qui peut lancer
du code directement d'un double-clic."""

from __future__ import annotations

import re
import struct

from ..report import Level

SRC = "Contrôle des programmes"

LOLBINS = re.compile(
    rb"(powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|"
    rb"bitsadmin|curl(\.exe)?\s|msiexec|forfiles|conhost|wmic|schtasks)", re.I)

RISKY_INNER = re.compile(
    rb"[\w\- ]{1,64}\.(exe|scr|pif|com|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|ps1|msi|dll|cpl)(;1)?\b",
    re.I)


def scan(ctx) -> None:
    fam = ctx.family
    disguised = any(f.level == Level.DANGER for f in ctx.report.findings)
    if disguised and fam in ("exe_pe", "exe_elf", "exe_macho", "java", "apk"):
        return  # déjà signalé comme programme déguisé ; « ne le lancez que si... » sèmerait le doute
    if fam == "exe_pe":
        _pe(ctx)
    elif fam == "exe_elf":
        ctx.add(Level.WARNING, "C'est un programme Linux",
                "L'ouvrir lance un programme. Ne lancez que des programmes que vous avez "
                "volontairement téléchargés depuis une source de confiance.", SRC)
    elif fam == "exe_macho":
        ctx.add(Level.WARNING, "C'est un programme Mac",
                "L'ouvrir lance un programme. Ne lancez que des programmes téléchargés "
                "volontairement sur l'App Store ou sur le site officiel du programme.", SRC)
    elif fam == "java":
        ctx.add(Level.WARNING, "C'est un programme Java",
                "Les programmes Java peuvent tout faire sur votre ordinateur. Ils servent "
                "souvent à envoyer des virus par e-mail. Ne l'ouvrez que si vous "
                "l'attendiez.", SRC)
    elif fam == "apk":
        ctx.add(Level.WARNING, "C'est un installateur d'application Android",
                "Les applications installées à partir d'un fichier (au lieu du Google Play "
                "Store) sont un moyen courant d'installer des applications espionnes ou de "
                "vol bancaire. N'installez des applications que depuis la boutique officielle.",
                SRC)
    elif fam == "shortcut_lnk":
        _lnk(ctx)
    elif fam == "iso":
        _disk_image(ctx)
    elif fam == "dmg":
        ctx.add(Level.WARNING, "C'est une image disque Mac (DMG)",
                "Les fichiers DMG servent à installer des programmes Mac. Ne l'ouvrez que si "
                "vous l'avez téléchargé vous-même sur le site officiel du programme.", SRC)
    elif fam == "onenote":
        _onenote(ctx)


def _pe(ctx) -> None:
    data = ctx.data
    kind = "programme Windows"
    signed = None
    tech = []
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] == b"PE\x00\x00":
            characteristics = struct.unpack_from("<H", data, pe_off + 22)[0]
            if characteristics & 0x2000:
                kind = "bibliothèque de programme Windows (DLL)"
            opt = pe_off + 24
            magic = struct.unpack_from("<H", data, opt)[0]
            dd = opt + (96 if magic == 0x10B else 112)  # répertoires de données
            sec_rva, sec_size = struct.unpack_from("<II", data, dd + 4 * 8)
            signed = sec_size > 0
            tech.append(f"PE32{'+' if magic == 0x20B else ''}, caractéristiques=0x{characteristics:04x}")
            tech.append(f"Signature Authenticode présente : {'oui' if signed else 'non'}")
    except (struct.error, IndexError):
        tech.append("En-tête PE illisible (programme abîmé ou inhabituel)")
    extra = ""
    if signed is False:
        extra = " Il n'a pas de signature numérique : son éditeur ne peut pas être vérifié."
    ctx.add(Level.WARNING, f"C'est un {kind}",
            "L'ouvrir lance un programme qui peut modifier votre ordinateur." + extra +
            " Ne le lancez que si vous l'avez volontairement téléchargé sur le site "
            "officiel d'un programme que vous connaissez.", SRC, "\n".join(tech))


def _utf16_strings(data: bytes, minimum: int = 4) -> list[str]:
    out = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minimum, data):
        out.append(m.group().decode("utf-16le", errors="ignore"))
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % (minimum + 2), data):
        out.append(m.group().decode("latin-1"))
    return out


def _lnk(ctx) -> None:
    strings = _utf16_strings(ctx.data[:65536])
    joined = " | ".join(strings)[:2000]
    if LOLBINS.search(joined.encode("utf-8", "ignore")) or re.search(r"https?://", joined, re.I):
        ctx.add(Level.DANGER, "Un raccourci qui lance des commandes en secret",
                "Ce raccourci Windows démarre un outil système (comme PowerShell ou l'invite "
                "de commandes) ou télécharge quelque chose sur Internet. Les raccourcis de "
                "ce genre sont une méthode bien connue pour installer des virus.", SRC,
                f"Textes trouvés dans le raccourci : {joined}")
    else:
        ctx.add(Level.WARNING, "C'est un raccourci Windows",
                "Un raccourci ouvre un autre fichier ou programme. Les raccourcis reçus par "
                "e-mail ou dans un téléchargement servent souvent à lancer des virus.", SRC,
                f"Textes trouvés dans le raccourci : {joined}")


def _disk_image(ctx) -> None:
    inner = sorted({m.group().decode("latin-1").strip() for m in
                    RISKY_INNER.finditer(ctx.data[:16 * 1024 * 1024])})[:10]
    if inner:
        ctx.add(Level.DANGER, "Une image disque (ISO) qui contient des programmes",
                "Cette image disque contient des programmes ou des scripts. Les pirates "
                "envoient des programmes dans des images disque pour échapper aux "
                "avertissements de sécurité.", SRC, "Fichiers à l'intérieur : " + ", ".join(inner))
    else:
        ctx.add(Level.WARNING, "C'est une image disque (ISO)",
                "Les images disque servent parfois à faire passer des programmes malgré les "
                "protections. Ne l'ouvrez que si vous l'attendiez.", SRC)


def _onenote(ctx) -> None:
    data = ctx.data
    risky = RISKY_INNER.search(data) or b"This program cannot be run" in data \
        or re.search(rb"<hta:application|WScript\.Shell", data, re.I)
    if risky:
        ctx.add(Level.DANGER, "Un bloc-notes OneNote qui cache un programme",
                "Ce bloc-notes contient un programme ou un script joint. Les faux fichiers "
                "OneNote qui demandent de « double-cliquer pour afficher » sont une méthode "
                "connue pour installer des virus.", SRC)
    else:
        ctx.add(Level.NOTICE, "C'est un bloc-notes OneNote",
                "Si le bloc-notes affiche un bouton « Double-cliquez pour afficher le "
                "fichier », ne cliquez pas dessus.", SRC)

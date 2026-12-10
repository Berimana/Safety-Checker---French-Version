"""Recherche façon binwalk de fichiers cachés dans d'autres fichiers : un programme
Windows glissé dans un document, ou une archive ZIP collée à la fin d'une image."""

from __future__ import annotations

import re

from ..report import Level

SRC = "Recherche de contenu caché"
PE_STUB = re.compile(rb"MZ.{0,200}?This program (cannot|must) be run", re.S)
SKIP_FAMILIES = {"exe_pe", "exe_elf", "exe_macho", "java", "apk", "zip", "tar", "gzip",
                 "bzip2", "xz", "7z", "rar", "iso", "dmg", "ooxml", "odf"}
CARRIER_FAMILIES = {"jpeg", "png", "gif", "bmp", "tiff", "webp", "pdf", "mp3", "mp4",
                    "riff", "ogg", "flac", "text", "rtf", "html", "svg"}


def scan(ctx) -> None:
    if ctx.family in SKIP_FAMILIES or ctx.ext in ("msi", "msp", "exe", "dll"):
        return
    data = ctx.data
    m = PE_STUB.search(data, 1)
    if m:
        ctx.add(Level.DANGER, "Un programme Windows est caché dans ce fichier",
                "Un programme complet a été trouvé caché dans ce fichier. Les vrais documents, "
                "images et fichiers de musique ne contiennent jamais de programme.", SRC,
                f"En-tête de programme trouvé à la position {m.start()}")

    if ctx.family in CARRIER_FAMILIES:
        off = data.find(b"PK\x03\x04", 1)
        if off != -1 and b"PK\x05\x06" in data[off:]:
            ctx.add(Level.NOTICE, "Une autre archive est cachée dans ce fichier",
                    "Une archive ZIP a été trouvée collée dans ce fichier. C'est inhabituel "
                    "pour ce type de fichier. Son contenu a aussi été vérifié.", SRC,
                    f"Les données ZIP commencent à la position {off}")
            ctx.engine.scan_embedded(ctx, "archive_cachee.zip", data[off:], "Caché dans le fichier")

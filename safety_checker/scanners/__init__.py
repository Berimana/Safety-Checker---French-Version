"""Tous les contrôles. Chaque module fournit une fonction `scan(ctx)`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Scanner:
    label: str                         # nom affiché sous « Vérifié par »
    families: frozenset[str] | None    # None = tous les fichiers
    run: Callable                      # run(ctx) -> None | False (False = ne s'est pas exécuté)
    external: bool = False             # utilise un programme externe (antivirus)

    def applies(self, ctx) -> bool:
        return self.families is None or ctx.family in self.families


def all_scanners() -> list[Scanner]:
    from . import (antivirus, archives, common, documents, embedded, executables,
                   images, pdf, textual, yara_rules)

    ARCHIVES = {"zip", "gzip", "tar", "bzip2", "xz", "7z", "rar"}
    ALL_FAMILIES = {"text", "html", "svg", "xml", "email", "pdf", "ole", "ooxml", "odf", "rtf",
                    "jpeg", "png", "gif", "bmp", "tiff", "webp", "ico", "heic", "exe_pe",
                    "exe_elf", "exe_macho", "java", "apk", "shortcut_lnk", "iso", "dmg",
                    "onenote", "riff", "mp4", "mp3", "ogg", "flac", "unknown", "empty"} | ARCHIVES
    text_like = frozenset({"text", "html", "svg", "xml", "email"})
    return [
        Scanner("Contrôle du nom et du type", None, common.scan),
        Scanner("Contrôle des programmes", frozenset({"exe_pe", "exe_elf", "exe_macho", "java", "apk",
                                            "shortcut_lnk", "iso", "dmg", "onenote"}),
                executables.scan),
        Scanner("Contrôle PDF (pdfid)", frozenset({"pdf"}), pdf.scan),
        Scanner("Contrôle Office (oletools)", frozenset({"ole", "ooxml", "odf", "rtf"}),
                documents.scan),
        Scanner("Contrôle des images", frozenset({"jpeg", "png", "gif", "bmp", "tiff", "webp",
                                          "ico", "heic"}), images.scan),
        Scanner("Pages web, e-mails et arnaques", text_like, textual.scan),
        Scanner("Contrôle des archives", frozenset({"zip", "gzip", "tar", "bzip2", "xz", "7z",
                                            "rar"}), archives.scan),
        Scanner("Recherche de contenu caché", None, embedded.scan),
        # les archives sont ignorées ici : chaque fichier qu'elles contiennent est analysé séparément
        Scanner("Signatures de logiciels malveillants (YARA)", frozenset(ALL_FAMILIES - ARCHIVES), yara_rules.scan),
        Scanner("Antivirus ClamAV", None, antivirus.scan_clamav, external=True),
        Scanner("Windows Defender", None, antivirus.scan_defender, external=True),
    ]

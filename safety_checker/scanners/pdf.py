"""Contrôles des PDF, basés sur pdfid de Didier Stevens et sur l'examen des flux
compressés (où les pirates aiment cacher du JavaScript)."""

from __future__ import annotations

import re
import zlib

from ..report import Level
from . import textual

SRC = "Contrôle PDF (pdfid)"

RISKY_NAME = re.compile(
    rb"/(?:UF|F)\s*\(([^)]{1,200}\.(?:exe|scr|bat|cmd|vbs|js|jse|hta|lnk|ps1|msi|dll|jar|"
    rb"docm|xlsm|pptm|zip|iso|img|wsf|cpl))\)", re.I)
STREAM_RE = re.compile(rb"stream\r?\n(.*?)endstream", re.S)
URI_RE = re.compile(rb"/URI\s*\(([^)]{4,2000})\)")
MAX_INFLATE = 40 * 1024 * 1024


def _pdfid_counts(path: str) -> tuple[dict[str, tuple[int, int]], dict[str, str]]:
    from pdfid.pdfid import PDFiD  # pdfid de Didier Stevens (paquet PyPI)

    xml = PDFiD(path, allNames=False, extraData=False, disarm=False, force=True)
    root = xml.documentElement
    attrs = {k: root.getAttribute(k) for k in
             ("IsPDF", "ErrorOccured", "ErrorMessage", "CountEOF", "CountCharsAfterLastEOF")}
    counts = {}
    for node in root.getElementsByTagName("Keyword"):
        counts[node.getAttribute("Name")] = (int(node.getAttribute("Count") or 0),
                                             int(node.getAttribute("HexcodeCount") or 0))
    return counts, attrs


def _inflate_streams(data: bytes) -> list[bytes]:
    out, total = [], 0
    for m in STREAM_RE.finditer(data):
        raw = m.group(1)
        try:
            d = zlib.decompressobj()
            res = d.decompress(raw, 10 * 1024 * 1024)
        except zlib.error:
            continue
        if res:
            out.append(res)
            total += len(res)
            if total > MAX_INFLATE:
                break
    return out


def scan(ctx) -> None:
    try:
        counts, attrs = _pdfid_counts(ctx.path)
    except Exception as e:  # PDF abîmé
        counts, attrs = {}, {"ErrorOccured": "True", "ErrorMessage": str(e)}

    data = ctx.data
    inflated = _inflate_streams(data)
    blob = data + b"\n".join(inflated)

    def n(key: str) -> int:
        # nombre trouvé par pdfid + occurrences cachées dans les flux compressés
        hidden = sum(len(re.findall(re.escape(key.encode()) + rb"(?![A-Za-z])", s))
                     for s in inflated)
        return counts.get(key, (0, 0))[0] + hidden

    hex_obfuscated = [k for k, (_, h) in counts.items() if h > 0]
    tech = ", ".join(f"{k}={v[0]}" for k, v in counts.items() if v[0]) or "aucun mot-clé"
    tech = f"Mots-clés comptés par pdfid : {tech}"

    js = n("/JS") + n("/JavaScript")
    auto = n("/OpenAction") + n("/AA")

    if attrs.get("ErrorOccured") == "True" and not counts:
        ctx.add(Level.NOTICE, "Le PDF n'a pas pu être lu entièrement",
                "Ce PDF semble abîmé ou inhabituel : il n'a pu être vérifié qu'en partie. "
                "Les PDF abîmés sont en général sans danger, mais peuvent cacher des choses.",
                SRC, attrs.get("ErrorMessage", ""))

    if hex_obfuscated:
        ctx.add(Level.DANGER, "Le PDF cache volontairement son contenu",
                "Certaines instructions internes du PDF sont écrites de façon déguisée. Les "
                "PDF normaux ne font jamais cela : c'est une technique pour échapper aux "
                "antivirus.", SRC, "Noms déguisés : " + ", ".join(hex_obfuscated))

    if js and auto:
        ctx.add(Level.DANGER, "Le PDF lance un programme dès son ouverture",
                "Ce PDF contient du code JavaScript réglé pour démarrer automatiquement "
                "quand vous l'ouvrez. C'est le fonctionnement le plus courant des virus PDF.",
                SRC, tech)
    elif js:
        ctx.add(Level.WARNING, "Le PDF contient du code informatique (JavaScript)",
                "Certains formulaires utilisent JavaScript de façon légitime, mais il sert "
                "aussi dans des attaques. Soyez prudent si vous n'attendiez pas ce PDF.",
                SRC, tech)

    if n("/Launch"):
        ctx.add(Level.DANGER, "Le PDF essaie de lancer d'autres programmes",
                "Ce PDF contient une instruction pour lancer un programme ou une commande "
                "sur votre ordinateur. Un document normal n'en a pas besoin.", SRC, tech)

    risky_names = sorted({m.group(1).decode("latin-1") for m in RISKY_NAME.finditer(blob)})
    embedded_programs = [s for s in inflated if s[:2] == b"MZ" and b"This program" in s[:400]]
    if risky_names or embedded_programs:
        ctx.add(Level.DANGER, "Le PDF transporte un programme caché",
                "Un programme ou un script est joint à l'intérieur de ce PDF. Ouvrir cette "
                "pièce jointe pourrait installer un virus.", SRC,
                "Noms joints : " + (", ".join(risky_names) or "(données de programme trouvées)"))
    elif n("/EmbeddedFile"):
        ctx.add(Level.WARNING, "Le PDF contient des fichiers joints",
                "Ce PDF contient d'autres fichiers. N'ouvrez pas les pièces jointes d'un PDF "
                "si vous ne savez pas ce que c'est.", SRC, tech)

    if n("/RichMedia"):
        ctx.add(Level.WARNING, "Le PDF contient du Flash ou du multimédia",
                "Le multimédia intégré aux PDF a déjà servi dans des attaques.", SRC, tech)
    if n("/XFA"):
        ctx.add(Level.NOTICE, "Le PDF utilise un formulaire interactif",
                "Ce PDF contient un type particulier de formulaire interactif (XFA). C'est "
                "en général sans danger.", SRC, tech)
    if n("/SubmitForm"):
        ctx.add(Level.NOTICE, "Le PDF peut envoyer ce que vous tapez à un site web",
                "Ce PDF contient un formulaire qui envoie son contenu sur Internet. Ne tapez "
                "jamais de mot de passe ni de coordonnées bancaires dans un PDF.", SRC, tech)
    if n("/Encrypt"):
        ctx.add(Level.NOTICE, "Le PDF est chiffré",
                "Ce PDF est protégé ou chiffré : une partie de son contenu n'a pas pu être "
                "vérifiée.", SRC, tech)

    after_eof = attrs.get("CountCharsAfterLastEOF") or "0"
    if after_eof.isdigit() and int(after_eof) > 2048:
        ctx.add(Level.NOTICE, "Des données ont été ajoutées après la fin du PDF",
                "Quelque chose a été ajouté après la fin de ce document. C'est souvent sans "
                "danger (par exemple après une modification), mais cela peut servir à cacher "
                "des choses.", SRC, f"{after_eof} octets après le dernier %%EOF")

    # Liens dans le PDF : les PDF d'hameçonnage contiennent souvent un gros lien « Voir le document »
    urls = [u.decode("latin-1", "ignore").strip() for u in URI_RE.findall(blob)]
    if urls:
        textual.check_urls(ctx, urls, context_text="", source=SRC, where="dans ce PDF")

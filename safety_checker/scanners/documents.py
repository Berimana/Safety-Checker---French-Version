"""Documents Microsoft Office, LibreOffice et RTF, analysés avec oletools
(olevba, oleid, msodde, rtfobj) et recherche de modèles distants."""

from __future__ import annotations

import io
import logging
import re
import zipfile

from ..report import Level
from . import textual

SRC = "Contrôle Office (oletools)"

RISKY_EMBED = re.compile(
    rb"[\w\- ]{1,64}\.(exe|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|ps1|msi|dll|cpl|jar)\b", re.I)
DANGEROUS_VBA = re.compile(
    r"(shell|wscript|powershell|createobject|urldownloadtofile|xmlhttp|winhttp|adodb\.stream|"
    r"savetofile|run|exec|callbyname|environ|kill|regwrite|virtualalloc|rtlmovememory)", re.I)

logging.getLogger("olevba").setLevel(logging.CRITICAL)
logging.getLogger("msodde").setLevel(logging.CRITICAL)
logging.getLogger("oleid").setLevel(logging.CRITICAL)
logging.getLogger("rtfobj").setLevel(logging.CRITICAL)


def scan(ctx) -> None:
    fam = ctx.family
    if fam in ("ole", "ooxml"):
        _macros(ctx)
        _oleid(ctx)
        _dde(ctx)
    if fam == "ooxml":
        _ooxml_relationships(ctx)
    elif fam == "odf":
        _odf(ctx)
    elif fam == "rtf":
        _rtf(ctx)


def _macros(ctx) -> None:
    from oletools.olevba import VBA_Parser

    vp = VBA_Parser(ctx.path, data=ctx.data if not ctx.truncated else None)
    try:
        has_vba = vp.detect_vba_macros()
        has_xlm = False
        try:
            has_xlm = bool(vp.detect_xlm_macros())
        except Exception:
            pass
        if not (has_vba or has_xlm):
            return
        results = vp.analyze_macros() or []
        auto = sorted({kw for t, kw, _ in results if t == "AutoExec"})
        susp = sorted({kw for t, kw, _ in results if t == "Suspicious"})
        iocs = sorted({kw for t, kw, _ in results if t == "IOC"})
        tech = (f"Démarrage automatique : {', '.join(auto) or '-'}\n"
                f"Suspect : {', '.join(susp) or '-'}\n"
                f"Indicateurs : {', '.join(iocs[:20]) or '-'}\n"
                f"Macros Excel 4 (XLM) : {'oui' if has_xlm else 'non'}")
        dangerous = [k for k in susp if DANGEROUS_VBA.search(k)]
        if has_xlm or (auto and dangerous):
            ctx.add(Level.DANGER, "Le document contient une macro dangereuse",
                    "Ce document contient une macro (un petit programme) qui démarre toute "
                    "seule et peut télécharger ou lancer d'autres programmes. C'est l'un des "
                    "moyens les plus courants par lesquels les virus arrivent par e-mail. "
                    "S'il vous demande « Activer le contenu », ne le faites pas.", SRC, tech)
        elif auto or dangerous:
            ctx.add(Level.WARNING, "Le document contient une macro suspecte",
                    "Ce document contient une macro (un petit programme) aux fonctions "
                    "risquées. Ne cliquez jamais sur « Activer le contenu » ou « Activer les "
                    "macros » sans savoir exactement pourquoi le document en a besoin.", SRC, tech)
        else:
            ctx.add(Level.WARNING, "Le document contient une macro",
                    "Les macros sont de petits programmes dans les documents. Les documents "
                    "que vous recevez en ont rarement besoin. Ne cliquez pas sur « Activer le "
                    "contenu ».", SRC, tech)
        if iocs:
            textual.check_urls(ctx, [i for i in iocs if i.lower().startswith("http")], "",
                               SRC, "utilisé par la macro")
    finally:
        vp.close()


def _oleid(ctx) -> None:
    from oletools.oleid import OleID

    try:
        indicators = OleID(ctx.path).check()
    except Exception:
        return
    by_id = {i.id: i for i in indicators}
    enc = by_id.get("encrypted")
    if enc is not None and enc.value is True:
        ctx.add(Level.NOTICE, "Le document est protégé par un mot de passe",
                "Comme il est chiffré, son contenu n'a pu être vérifié qu'en partie. Les "
                "pirates chiffrent parfois des documents pour cacher des macros : méfiez-vous "
                "si le mot de passe était donné dans le même e-mail.", SRC)
    flash = by_id.get("flash")
    if flash is not None and isinstance(flash.value, int) and flash.value > 0:
        ctx.add(Level.WARNING, "Le document contient du contenu Flash",
                "Les objets Flash dans les documents ont été très utilisés dans des attaques.", SRC)


def _dde(ctx) -> None:
    from oletools import msodde

    try:
        links = msodde.process_maybe_encrypted(ctx.path, field_filter_mode=msodde.FIELD_FILTER_BLACKLIST)
    except Exception:
        return
    if links and links.strip():
        ctx.add(Level.DANGER, "Le document peut lancer des commandes tout seul (DDE)",
                "Ce document contient une instruction cachée (champ DDE) qui peut démarrer "
                "des programmes sur votre ordinateur. Les documents normaux ne l'utilisent pas.",
                SRC, links.strip()[:500])


def _ooxml_relationships(ctx) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(ctx.data))
    except zipfile.BadZipFile:
        return
    remote, links, risky_embeds, embeds = [], [], [], []
    with z:
        for info in z.infolist():
            n = info.filename
            if n.endswith(".rels") and info.file_size < 5_000_000:
                xml = z.read(n).decode("utf-8", "replace")
                for rel in re.finditer(r"<Relationship\b[^>]*>", xml):
                    tag = rel.group(0)
                    if 'TargetMode="External"' not in tag:
                        continue
                    target = re.search(r'Target="([^"]*)"', tag)
                    kind = re.search(r'Type="[^"]*/([^"/]+)"', tag)
                    target = target.group(1) if target else ""
                    kind = kind.group(1) if kind else ""
                    if kind in ("attachedTemplate", "oleObject", "frame", "subDocument", "package"):
                        remote.append(f"{kind} : {target}")
                    elif kind == "hyperlink":
                        links.append(target)
            elif "/embeddings/" in n and info.file_size < 50_000_000:
                blob = z.read(n)
                embeds.append(n)
                if b"This program cannot be run" in blob or RISKY_EMBED.search(blob):
                    risky_embeds.append(n)
    if remote:
        ctx.add(Level.DANGER, "Le document télécharge du contenu sur Internet à l'ouverture",
                "À l'ouverture, ce document va chercher un modèle ou un objet sur Internet. "
                "Cette ruse (« injection de modèle ») sert à télécharger des virus sans "
                "aucune macro visible.", SRC, "\n".join(remote[:10]))
    if risky_embeds:
        ctx.add(Level.DANGER, "Le document cache un programme",
                "Un programme ou un script est glissé dans ce document sous forme d'icône ou "
                "d'objet. Un double-clic dessus le lancerait.", SRC, "\n".join(risky_embeds[:10]))
    elif embeds:
        ctx.add(Level.NOTICE, "Le document contient des objets intégrés",
                "D'autres fichiers sont intégrés à ce document (par exemple un graphique ou "
                "un tableau). C'est en général sans danger ; n'ouvrez pas les icônes intégrées "
                "que vous ne reconnaissez pas.", SRC, "\n".join(embeds[:10]))
    if links:
        textual.check_urls(ctx, links, "", SRC, "dans le document")


def _odf(ctx) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(ctx.data))
    except zipfile.BadZipFile:
        return
    with z:
        names = z.namelist()
        macro_files = [n for n in names if n.startswith(("Basic/", "Scripts/")) and not n.endswith("/")]
        code = ""
        for n in macro_files[:50]:
            code += z.read(n).decode("utf-8", "replace")
        events = ""
        if "content.xml" in names:
            content = z.read("content.xml").decode("utf-8", "replace")
            events = " ".join(re.findall(r"script:event-listener[^>]*", content))
    if not macro_files or not re.search(r"(sub |function |macro:)", code + events, re.I):
        return
    if re.search(r"(shell\s*\(|createobject|wscript|powershell|http)", code, re.I):
        ctx.add(Level.DANGER, "Le document contient une macro dangereuse",
                "Ce document LibreOffice contient une macro qui peut lancer des programmes ou "
                "se connecter à Internet. N'autorisez pas l'exécution des macros.", SRC, code[:500])
    else:
        ctx.add(Level.WARNING, "Le document contient une macro",
                "Ce document LibreOffice contient des macros (de petits programmes). Ne les "
                "autorisez pas, sauf si vous savez pourquoi elles sont nécessaires.", SRC)


def _rtf(ctx) -> None:
    from oletools.rtfobj import RtfObjParser

    parser = RtfObjParser(ctx.data)
    parser.parse()
    autoupdate = b"\\objupdate" in ctx.data
    found = []
    for obj in parser.objects:
        if not getattr(obj, "is_ole", False):
            continue
        cls = (obj.class_name or b"").decode("latin-1", "replace")
        name = getattr(obj, "filename", None) or ""
        if isinstance(name, bytes):
            name = name.decode("latin-1", "replace")
        found.append(f"classe={cls} fichier={name}")
        if cls.lower().startswith("equation"):
            ctx.add(Level.DANGER, "Le document attaque une ancienne faille d'Office",
                    "Ce document RTF contient un objet « Éditeur d'équations », la méthode "
                    "utilisée par de nombreux virus pour prendre le contrôle des ordinateurs "
                    "équipés d'anciennes versions de Microsoft Office.", SRC, f"Classe OLE : {cls}")
        elif getattr(obj, "is_package", False) and re.search(
                r"\.(exe|scr|bat|cmd|vbs|js|jse|wsf|hta|lnk|ps1|dll|cpl|jar)$", name, re.I):
            ctx.add(Level.DANGER, "Le document cache un programme",
                    f"Un programme nommé « {name} » est glissé dans ce document.", SRC)
    if found and not any(f.level == Level.DANGER for f in ctx.report.findings):
        level = Level.WARNING if autoupdate else Level.NOTICE
        ctx.add(level, "Le document contient des objets intégrés",
                "D'autres fichiers ou objets sont intégrés à ce document RTF"
                + (", réglés pour se charger automatiquement." if autoupdate else ".")
                + " N'ouvrez pas les icônes que vous ne reconnaissez pas.", SRC,
                "\n".join(found[:10]))

"""Images : vérifie que l'image est réelle, cherche du code caché dans ses
métadonnées ou après sa fin, et prévient quand une photo révèle un lieu.
Utilise Pillow, et ExifTool s'il est installé."""

from __future__ import annotations

import json
import re
import subprocess
import warnings

from ..report import Level
from .tools import find_tool, hidden_window_flags, tool_command

SRC = "Contrôle des images"
CODE_IN_META = re.compile(
    rb"(<\?php|<script|eval\s*\(|base64_decode|powershell|cmd\.exe|/bin/sh|"
    rb"document\.write|WScript\.Shell|system\s*\()", re.I)


def _trailing_bytes(data: bytes, family: str) -> int:
    if family == "jpeg":
        end = data.rfind(b"\xff\xd9")
        return len(data) - (end + 2) if end != -1 else 0
    if family == "png":
        end = data.rfind(b"IEND")
        return len(data) - (end + 8) if end != -1 else 0
    return 0


def _exiftool_meta(path: str) -> dict | None:
    exe = find_tool("exiftool")
    if not exe:
        return None
    try:
        out = subprocess.run([*tool_command(exe), "-j", "-n", "-G", path], capture_output=True, timeout=60,
                             **hidden_window_flags())
        return json.loads(out.stdout.decode("utf-8", "replace"))[0]
    except Exception:
        return None


def _fmt(v) -> str:
    return f"{v:.5f}".replace(".", ",") if isinstance(v, float) else str(v)


def scan(ctx) -> None:
    data = ctx.data
    gps = None
    meta_used = "Pillow"

    meta = _exiftool_meta(ctx.path)
    if meta is not None:
        meta_used = "ExifTool"
        lat = next((v for k, v in meta.items() if k.endswith("GPSLatitude")), None)
        lon = next((v for k, v in meta.items() if k.endswith("GPSLongitude")), None)
        if lat is not None and lon is not None:
            gps = (lat, lon)
        blob = json.dumps(meta).encode()
        if CODE_IN_META.search(blob):
            ctx.add(Level.WARNING, "L'image cache du code informatique dans ses informations",
                    "Du texte qui ressemble à du code informatique a été trouvé dans les "
                    "informations cachées de l'image (métadonnées). Une photo normale n'en "
                    "contient pas.", "ExifTool")

    if ctx.family != "heic":
        try:
            from PIL import Image
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(ctx.path) as img:
                    img.verify()
                with Image.open(ctx.path) as img:
                    exif = img.getexif()
                    if gps is None:
                        g = exif.get_ifd(0x8825) if exif else {}
                        if g and 2 in g and 4 in g:
                            gps = ("présent", "présent")
        except (Image.DecompressionBombError, Image.DecompressionBombWarning):
            ctx.add(Level.WARNING, "L'image est anormalement immense",
                    "Cette image prétend être gigantesque, une ruse pour bloquer ou faire "
                    "planter le programme qui l'ouvre.", SRC)
        except Exception as e:
            ctx.add(Level.NOTICE, "L'image semble abîmée",
                    "Cette image n'a pas pu être lue correctement. Elle est peut-être abîmée, "
                    "ou ce n'est peut-être pas une vraie image.", SRC, str(e)[:300])

    trailing = _trailing_bytes(data, ctx.family)
    if trailing > 256:
        ctx.add(Level.NOTICE, "Des données sont cachées après l'image",
                f"Environ {trailing} octets ont été ajoutés après la fin de l'image. Certains "
                "appareils photo et applications le font sans danger, mais cela peut aussi "
                "servir à cacher des choses.", SRC, f"{trailing} octets après la fin")

    if meta is None and CODE_IN_META.search(data[:256 * 1024]):
        ctx.add(Level.WARNING, "L'image cache du code informatique",
                "Du texte qui ressemble à du code informatique a été trouvé dans cette image. "
                "Une photo normale n'en contient pas.", SRC)

    if gps:
        where = f" (latitude {_fmt(gps[0])}, longitude {_fmt(gps[1])})" if gps[0] != "présent" else ""
        ctx.add(Level.NOTICE, "La photo contient le lieu où elle a été prise",
                "L'ouvrir n'est pas dangereux, mais la photo enregistre des coordonnées GPS"
                f"{where}. Si vous la partagez en ligne, d'autres personnes pourraient voir "
                "où elle a été prise, par exemple votre domicile.", f"{SRC} ({meta_used})")

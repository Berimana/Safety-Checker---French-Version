"""Détermine ce qu'est *vraiment* un fichier d'après son contenu (nombres magiques),
indépendamment de son nom - comme la commande Unix `file`."""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass


@dataclass(frozen=True)
class FileType:
    family: str        # routing key for scanners
    description: str   # affichée à l'utilisateur


# Familles qui peuvent exécuter du code à l'ouverture
EXECUTABLE_FAMILIES = {"exe_pe", "exe_elf", "exe_macho", "java", "apk", "shortcut_lnk"}

# extension -> familles acceptables pour cette extension
EXPECTED: dict[str, set[str]] = {
    # documents
    "pdf": {"pdf"},
    "doc": {"ole", "rtf", "html", "xml"}, "dot": {"ole", "rtf"},
    "xls": {"ole", "html", "xml", "text"}, "ppt": {"ole"}, "msg": {"ole"},
    "docx": {"ooxml"}, "xlsx": {"ooxml"}, "pptx": {"ooxml"},
    "docm": {"ooxml"}, "xlsm": {"ooxml"}, "pptm": {"ooxml"}, "dotm": {"ooxml"},
    "odt": {"odf"}, "ods": {"odf"}, "odp": {"odf"},
    "rtf": {"rtf"},
    # images
    "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "png": {"png"}, "gif": {"gif"},
    "bmp": {"bmp"}, "tif": {"tiff"}, "tiff": {"tiff"}, "webp": {"webp"},
    "ico": {"ico"}, "heic": {"heic"}, "heif": {"heic"}, "svg": {"svg", "xml"},
    # text / web
    "txt": {"text", "empty"}, "csv": {"text", "empty"}, "log": {"text", "empty"},
    "md": {"text", "empty"}, "json": {"text", "empty"}, "xml": {"xml", "text"},
    "html": {"html", "text", "xml"}, "htm": {"html", "text", "xml"},
    "eml": {"email", "text"},
    # archives
    "zip": {"zip", "ooxml", "odf", "java", "apk"}, "gz": {"gzip"}, "tgz": {"gzip"},
    "tar": {"tar"}, "7z": {"7z"}, "rar": {"rar"}, "bz2": {"bzip2"}, "xz": {"xz"},
    "iso": {"iso"}, "img": {"iso", "unknown"}, "dmg": {"dmg", "unknown"},
    # media
    "mp3": {"mp3"}, "wav": {"riff"}, "avi": {"riff"}, "mp4": {"mp4"},
    "m4a": {"mp4"}, "mov": {"mp4"}, "ogg": {"ogg"}, "flac": {"flac"},
    # programs (expected to be programs)
    "exe": {"exe_pe"}, "dll": {"exe_pe"}, "scr": {"exe_pe"}, "msi": {"ole"},
    "jar": {"java", "zip"}, "apk": {"apk", "zip"}, "lnk": {"shortcut_lnk"},
}

# Extensions qui ressemblent à des « documents normaux » pour un non-spécialiste
DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf",
    "txt", "csv", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic",
    "mp3", "mp4", "mov", "wav", "avi", "m4a",
}


def _is_text(sample: bytes) -> bool:
    if not sample:
        return False
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    if b"\x00" in sample[:4096]:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        # a multi-byte character cut at the end of the sample is fine
        if e.start >= len(sample) - 3:
            return True
    printable = sum(1 for b in sample if b in b"\t\r\n" or 32 <= b < 127 or b >= 160)
    return printable / len(sample) > 0.92


def _zip_family(data: bytes) -> FileType:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = set(z.namelist())
    except Exception:
        return FileType("zip", "Archive ZIP (endommagée)")
    if "[Content_Types].xml" in names:
        if any(n.startswith("word/") for n in names):
            return FileType("ooxml", "Document Microsoft Word")
        if any(n.startswith("xl/") for n in names):
            return FileType("ooxml", "Classeur Microsoft Excel")
        if any(n.startswith("ppt/") for n in names):
            return FileType("ooxml", "Présentation Microsoft PowerPoint")
        return FileType("ooxml", "Document Microsoft Office")
    if "mimetype" in names and any(n == "content.xml" for n in names):
        return FileType("odf", "Document OpenDocument (LibreOffice)")
    if "AndroidManifest.xml" in names:
        return FileType("apk", "Application Android (APK)")
    if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
        return FileType("java", "Programme Java (JAR)")
    return FileType("zip", "Archive ZIP")


def identify(data: bytes, size: int) -> FileType:
    """`data` est le début du fichier (idéalement le fichier entier)."""
    head = data[:4096]
    if size == 0:
        return FileType("empty", "Fichier vide")

    if head.startswith(b"MZ"):
        return FileType("exe_pe", "Programme Windows")
    if head.startswith(b"\x7fELF"):
        return FileType("exe_elf", "Programme Linux")
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        if head[:4] == b"\xca\xfe\xba\xbe" and int.from_bytes(head[4:8], "big") > 40:
            return FileType("java", "Fichier de classe Java")
        return FileType("exe_macho", "Programme Mac")
    if b"%PDF" in head[:1024]:
        return FileType("pdf", "Document PDF")
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _zip_family(data)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return FileType("ole", "Document Microsoft Office (ancien format)")
    if head.startswith(b"{\\rt"):
        return FileType("rtf", "Document texte enrichi (RTF)")
    if head.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return FileType("shortcut_lnk", "Raccourci Windows")
    if head.startswith(b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d"):
        return FileType("onenote", "Bloc-notes Microsoft OneNote")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return FileType("png", "Image PNG")
    if head.startswith(b"\xff\xd8\xff"):
        return FileType("jpeg", "Photo JPEG")
    if head.startswith((b"GIF87a", b"GIF89a")):
        return FileType("gif", "Image GIF")
    if head.startswith(b"BM") and len(head) > 26:
        return FileType("bmp", "Image BMP")
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return FileType("tiff", "Image TIFF")
    if head.startswith(b"\x00\x00\x01\x00"):
        return FileType("ico", "Icône")
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return FileType("webp", "Image WebP")
    if head[:4] == b"RIFF":
        return FileType("riff", "Fichier audio/vidéo (RIFF)")
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"mif1", b"msf1", b"hevc"):
            return FileType("heic", "Photo HEIC")
        return FileType("mp4", "Fichier vidéo/audio (MP4/MOV)")
    if head.startswith(b"ID3") or head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return FileType("mp3", "Audio MP3")
    if head.startswith(b"OggS"):
        return FileType("ogg", "Audio/vidéo Ogg")
    if head.startswith(b"fLaC"):
        return FileType("flac", "Audio FLAC")
    if head.startswith(b"\x1f\x8b"):
        return FileType("gzip", "Fichier compressé GZIP")
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return FileType("7z", "Archive 7-Zip")
    if head.startswith(b"Rar!\x1a\x07"):
        return FileType("rar", "Archive RAR")
    if head.startswith(b"BZh"):
        return FileType("bzip2", "Fichier compressé BZIP2")
    if head.startswith(b"\xfd7zXZ\x00"):
        return FileType("xz", "Fichier compressé XZ")
    if len(data) > 262 and data[257:262] == b"ustar":
        return FileType("tar", "Archive TAR")
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return FileType("iso", "Image disque (ISO)")
    if b"koly" in data[-512:]:
        return FileType("dmg", "Image disque Mac (DMG)")

    if _is_text(head):
        low = head.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
        sample = head.lower()
        if low.startswith(b"<svg") or (b"<svg" in sample and low.startswith(b"<?xml")):
            return FileType("svg", "Image SVG (dessin)")
        if low.startswith((b"<!doctype html", b"<html")) or b"<html" in sample[:1024]:
            return FileType("html", "Page web (HTML)")
        if low.startswith(b"<?xml"):
            return FileType("xml", "Fichier de données XML")
        header_hits = sum(1 for h in (b"\nfrom:", b"\nsubject:", b"\nto:", b"\ndate:",
                                      b"\nmime-version:", b"\nreceived:", b"\nmessage-id:")
                          if h in b"\n" + sample)
        if header_hits >= 3:
            return FileType("email", "Message e-mail")
        return FileType("text", "Fichier texte")
    return FileType("unknown", "Type de fichier inconnu")

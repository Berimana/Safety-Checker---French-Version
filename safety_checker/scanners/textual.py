"""Textes, pages web (HTML), dessins SVG et e-mails.

Recherche les arnaques écrites pour des humains (faux colis, faux remboursements
d'impôts, messages « Coucou maman »...), les fausses pages de connexion, les liens
dangereux et le code caché dans les pages. Les phrases sont recherchées en français
et en anglais.
"""

from __future__ import annotations

import email
import ipaddress
import re
from email import policy
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ..report import Level

SRC = "Pages web, e-mails et arnaques"

# --------------------------------------------------------------------------- liens

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "lnkd.in",
    "qrco.de", "urlz.fr", "shorturl.fr", "v.gd", "x.co", "y2u.be",
}
CONFUSING_TLDS = {"zip", "mov"}
CHEAP_TLDS = {"top", "xyz", "click", "icu", "cfd", "sbs", "rest", "monster", "buzz",
              "cyou", "bond", "lol", "quest", "support", "live", "online", "site", "shop",
              "info", "work", "gq", "tk", "ml", "cf", "ga"}
RISKY_DOWNLOAD = re.compile(r"\.(exe|scr|msi|apk|js|jse|vbs|hta|bat|cmd|ps1|lnk|jar|cpl|wsf)$", re.I)
ARCHIVE_DOWNLOAD = re.compile(r"\.(iso|img|dmg|pkg|zip|rar|7z)$", re.I)
# services qui enveloppent légitimement une autre adresse (archives web, protection des liens)
WRAPPERS = ("web.archive.org", "archive.org", "archive.ph", "archive.today", "google.com",
            "safelinks.protection.outlook.com", "urldefense.com", "l.facebook.com")

# marque -> domaines officiels (un lien qui cite la marque ailleurs est suspect)
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.fr", "paypal.me", "paypalobjects.com"),
    "amazon": ("amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de", "amazon.es",
               "amazon.it", "amazon.ca", "amazonaws.com", "media-amazon.com"),
    "apple": ("apple.com", "icloud.com"), "icloud": ("icloud.com", "apple.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com",
                  "outlook.com", "sharepoint.com", "office365.com", "windows.net"),
    "outlook": ("outlook.com", "live.com", "office.com", "microsoft.com"),
    "office365": ("office.com", "microsoft.com", "office365.com"),
    "google": ("google.com", "google.fr", "gmail.com", "googleusercontent.com", "goo.gl",
               "youtube.com", "gstatic.com", "googleapis.com"),
    "netflix": ("netflix.com",), "facebook": ("facebook.com", "fb.com", "fb.me"),
    "instagram": ("instagram.com",), "whatsapp": ("whatsapp.com", "wa.me"),
    "ameli": ("ameli.fr",), "impots": ("impots.gouv.fr",), "antai": ("antai.gouv.fr",),
    "laposte": ("laposte.fr", "laposte.net", "labanquepostale.fr"),
    "colissimo": ("colissimo.fr", "laposte.fr"), "chronopost": ("chronopost.fr",),
    "mondialrelay": ("mondialrelay.fr", "mondialrelay.com"), "dhl": ("dhl.com", "dhl.fr", "dhl.de"),
    "fedex": ("fedex.com",), "ups": ("ups.com",), "dpd": ("dpd.fr", "dpd.com"),
    "labanquepostale": ("labanquepostale.fr",), "creditagricole": ("credit-agricole.fr",),
    "bnpparibas": ("bnpparibas", "bnpparibas.fr", "bnpparibas.com", "mabanque.bnpparibas"),
    "societegenerale": ("societegenerale.fr", "sg.fr"), "caf": ("caf.fr",),
    "franceconnect": ("franceconnect.gouv.fr",), "moncompteformation": ("moncompteformation.gouv.fr",),
    "edf": ("edf.fr",), "orange": ("orange.fr", "orange.com"), "sfr": ("sfr.fr",),
    "bouygues": ("bouyguestelecom.fr", "bouygues.com"), "vinted": ("vinted.fr", "vinted.com"),
    "leboncoin": ("leboncoin.fr",), "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",), "wetransfer": ("wetransfer.com", "we.tl"),
    "binance": ("binance.com",), "coinbase": ("coinbase.com",),
}

BRAND_NAMES = {
    "paypal": "PayPal", "icloud": "iCloud", "office365": "Office 365", "ameli": "Ameli (Assurance Maladie)",
    "impots": "les impôts (impots.gouv.fr)", "antai": "l'ANTAI (amendes)",
    "laposte": "La Poste", "labanquepostale": "La Banque Postale", "creditagricole": "Crédit Agricole",
    "bnpparibas": "BNP Paribas", "societegenerale": "Société Générale", "caf": "la CAF",
    "franceconnect": "FranceConnect", "moncompteformation": "Mon Compte Formation (CPF)",
    "edf": "EDF", "sfr": "SFR", "dhl": "DHL", "ups": "UPS", "dpd": "DPD", "mondialrelay": "Mondial Relay",
    "fedex": "FedEx", "whatsapp": "WhatsApp", "docusign": "DocuSign", "wetransfer": "WeTransfer",
    "leboncoin": "Leboncoin",
}


def brand_name(brand: str) -> str:
    return BRAND_NAMES.get(brand, brand.capitalize())


URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]{3,500}", re.I)


def _host_matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _normalize_lookalike(host: str) -> str:
    return (host.replace("rn", "m").replace("vv", "w").replace("0", "o")
            .replace("1", "l").replace("3", "e").replace("5", "s").replace("-", "")
            .replace("ı", "i"))


# Marques qui sont aussi des mots courants : seule une correspondance exacte compte,
# et le résultat est « prudence » plutôt que « danger » (orange-county.com n'est pas Orange).
COMMON_WORD_BRANDS = {"apple", "orange", "caf", "edf", "sfr", "ups", "dpd", "dhl",
                      "antai", "impots", "ameli", "outlook", "google"}


def _strip_accents(s: str) -> str:
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


def impersonated_brand(host: str) -> str | None:
    """Renvoie la marque qu'une adresse web imite, ou None."""
    host = host.lower().strip(".")
    tokens = [t for t in re.split(r"[.\-_]", host) if t]
    for brand, official in BRANDS.items():
        if any(_host_matches(host, d) for d in official):
            continue
        if brand in tokens:
            return brand
        if brand in COMMON_WORD_BRANDS:
            continue
        for t in tokens:
            look = _normalize_lookalike(t)
            if look == brand or (len(t) > len(brand) and
                                 (t.startswith(brand) or t.endswith(brand) or
                                  look.startswith(brand) or look.endswith(brand))):
                return brand   # paypa1.com, paypalsecure.net, secure-rnicrosoft.com
    return None


def brand_in_name(display: str) -> str | None:
    """Marque citée dans le nom affiché de l'expéditeur (« Service PayPal »)."""
    words = re.findall(r"[a-z0-9]+", _strip_accents(display.lower()))
    joined = "".join(words)
    for brand in BRANDS:
        if brand in words or (brand not in COMMON_WORD_BRANDS and brand in joined):
            return brand
    return None


def analyse_url(url: str) -> list[tuple[Level, str]]:
    """Renvoie une liste de (niveau, raison en langage simple) pour un lien."""
    reasons: list[tuple[Level, str]] = []
    u = url.strip().strip(".,;")
    if u.lower().startswith("www."):
        u = "http://" + u
    if u.lower().startswith("javascript:"):
        return [(Level.WARNING, "un lien qui exécute du code au lieu d'ouvrir une page")]
    try:
        parts = urlsplit(u)
    except ValueError:
        return reasons
    remote_file = parts.scheme.lower() == "smb" or u.startswith("\\\\") or (
        parts.scheme.lower() == "file" and parts.netloc not in ("", "localhost"))
    if remote_file:
        return [(Level.DANGER, "un lien qui ouvre un fichier sur un ordinateur distant")]
    if parts.scheme.lower() == "file":
        return reasons  # lien vers un fichier de cet ordinateur (ex. documentation hors ligne)
    host = (parts.hostname or "").lower()
    if not host:
        return reasons
    if "@" in parts.netloc:
        reasons.append((Level.WARNING, "un lien déguisé avec un « @ » pour cacher sa vraie destination"))
    try:
        ipaddress.ip_address(host)
        reasons.append((Level.WARNING, "un lien vers une adresse numérique au lieu d'un nom de site"))
    except ValueError:
        pass
    if "xn--" in host:
        reasons.append((Level.WARNING, "un nom de site qui utilise des lettres étrangères trompeuses"))
    if host in SHORTENERS:
        reasons.append((Level.NOTICE, "un lien raccourci qui cache sa vraie destination"))
    tld = host.rsplit(".", 1)[-1]
    if tld in CONFUSING_TLDS:
        reasons.append((Level.WARNING, f"un site qui se termine par « .{tld} », ce qui ressemble à un nom de fichier"))
    brand = impersonated_brand(host)
    if brand:
        level = Level.WARNING if brand in COMMON_WORD_BRANDS else Level.DANGER
        reasons.append((level, f"un site qui se fait passer pour {brand_name(brand)} ({host})"))
    if RISKY_DOWNLOAD.search(parts.path or ""):
        reasons.append((Level.WARNING, "un lien qui télécharge un programme"))
    elif ARCHIVE_DOWNLOAD.search(parts.path or ""):
        reasons.append((Level.NOTICE, "un lien qui télécharge une archive ou une image disque"))
    if tld in CHEAP_TLDS and not reasons:
        reasons.append((Level.INFO, f"un site avec une terminaison inhabituelle (.{tld})"))
    return reasons


def check_urls(ctx, urls, context_text: str, source: str = SRC, where: str = "") -> int:
    """Signale les liens suspects. Renvoie un score de suspicion utilisé par le contrôle des arnaques."""
    seen, worst, notes = set(), Level.INFO, []
    score = 0
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        for level, reason in analyse_url(url):
            notes.append((level, reason, url))
            worst = max(worst, level)
            score += {Level.DANGER: 3, Level.WARNING: 2, Level.NOTICE: 1}.get(level, 0)
    if not notes:
        return 0
    where = f" {where}" if where else ""
    listing = "\n".join(f"- {r} : {u[:200]}" for _, r, u in notes[:15])
    reasons = sorted({r for lvl, r, _ in notes if lvl >= Level.NOTICE})
    if worst >= Level.DANGER:
        ctx.add(Level.DANGER, f"Lien dangereux{where}",
                "Ce fichier contient " + " ; ".join(reasons[:3]) + ". Ne cliquez pas : les "
                "faux sites copient les vrais pour voler les mots de passe et les coordonnées "
                "bancaires.", source, listing)
    elif worst >= Level.WARNING:
        ctx.add(Level.WARNING, f"Lien suspect{where}",
                "Ce fichier contient " + " ; ".join(reasons[:3]) + ". Ne cliquez pas, sauf "
                "si vous êtes sûr de sa destination.", source, listing)
    elif worst >= Level.NOTICE:
        ctx.add(Level.NOTICE, f"Lien à destination cachée{where}",
                "Ce fichier contient " + " ; ".join(reasons[:3]) + ". Ces liens sont souvent "
                "sans danger, mais peuvent cacher de faux sites.", source, listing)
    else:
        ctx.add(Level.INFO, f"Adresse web inhabituelle{where}",
                " ; ".join(r for _, r, _ in notes[:3]).capitalize() + ".", source, listing)
    return score


# --------------------------------------------------------------------------- arnaques

SCAM_SIGNS: dict[str, tuple[str, int, list[str]]] = {
    # clé : (description en langage simple, poids, expressions)
    "urgency": ("il cherche à vous presser", 1, [
        r"\burgent\b", r"immediately", r"within (24|48|72) ?h", r"last (warning|reminder|notice)",
        r"final notice", r"act now", r"expires? today", r"will be (suspended|closed|blocked|deleted)",
        r"imm[ée]diatement", r"sous (24|48|72) ?h", r"dernier (avis|rappel)", r"derni[èe]re relance",
        r"sera (suspendu|bloqu[ée]|ferm[ée]|supprim[ée])", r"sans d[ée]lai", r"au plus vite"]),
    "credentials": ("il demande votre mot de passe, votre carte ou vos coordonnées bancaires", 1, [
        r"verify your (account|identity)", r"confirm your (identity|details|information|account)",
        r"update (your )?(payment|billing|card)", r"(enter|provide) your (card|password|pin)",
        r"bank details", r"card number", r"security code", r"\bcvv\b", r"one[- ]time code",
        r"v[ée]rifie[rz] votre (compte|identit[ée])", r"confirme[rz] vos (informations|coordonn[ée]es)",
        r"mettre? [àa] jour vos (informations|coordonn[ée]es)", r"coordonn[ée]es bancaires",
        r"num[ée]ro de carte", r"carte bancaire", r"\brib\b", r"mot de passe", r"code (de )?(v[ée]rification|confidentiel)",
        r"cryptogramme"]),
    "parcel": ("il parle d'un colis ou de frais de livraison", 1, [
        r"your (parcel|package|shipment)", r"could not be delivered", r"delivery (fee|attempt)",
        r"customs (fee|duty|charges)", r"redelivery", r"votre colis", r"frais de (livraison|douane|port)",
        r"n'a pas pu [êe]tre (livr|distribu)", r"r[ée]exp[ée]dition", r"avis de passage"]),
    "money": ("il promet de l'argent, un gain ou un remboursement", 1, [
        r"you (have )?won", r"congratulations", r"lottery", r"(unclaimed|your) inheritance", r"inheritance (fund|claim|of \$)", r"\brefund\b",
        r"cash prize", r"claim your", r"double your money", r"investment opportunity",
        r"vous avez (gagn[ée]|[ée]t[ée] s[ée]lectionn[ée])", r"f[ée]licitations", r"(un|votre) h[ée]ritage",
        r"remboursement", r"trop[- ]per[çc]u", r"loterie", r"gain de", r"rendement garanti"]),
    "authority": ("il prétend venir d'une banque, des impôts ou de l'Assurance Maladie", 1, [
        r"tax (office|refund)", r"\bhmrc\b", r"\birs\b", r"social security", r"health insurance",
        r"\bameli\b", r"carte vitale", r"assurance maladie", r"\bimp[ôo]ts\b", r"\bantai\b",
        r"amende", r"\bcpf\b", r"mon compte formation", r"crit'?air", r"gendarmerie", r"police nationale"]),
    "tech_support": ("il prétend que votre ordinateur ou votre téléphone est infecté", 2, [
        r"your (computer|pc|device|phone) (is|has been) (infected|hacked|locked|compromised)",
        r"virus (detected|found)", r"call (microsoft|apple) support", r"(microsoft|apple) technician",
        r"votre (ordinateur|appareil|t[ée]l[ée]phone) (est|a [ée]t[ée]) (infect|bloqu|pirat)",
        r"appelez (le )?support", r"assistance technique (microsoft|apple)"]),
    "blackmail": ("il vous menace ou prétend vous avoir filmé", 2, [
        r"i (have )?(hacked|recorded)", r"your webcam", r"intimate (video|photos)",
        r"pay (me )?in bitcoin", r"bitcoin (wallet|address)", r"j'ai (pirat[ée]|enregistr[ée])",
        r"votre webcam", r"vid[ée]o (compromettante|intime)", r"payer en bitcoin"]),
    "gift_cards": ("il demande un paiement en cartes cadeaux ou en coupons (PCS, Transcash...)", 2, [
        r"gift ?cards?", r"itunes card", r"google play card", r"steam card", r"carte[s]? cadeaux?",
        r"(carte|coupon|recharge|ticket)s? pcs\b", r"\bpcs (mastercard|card)", r"transcash", r"neosurf", r"paysafecard", r"coupons? recharge"]),
    "family": ("il se fait passer pour un proche qui a changé de numéro", 2, [
        r"hi (mum|mom|dad)", r"this is my new number", r"lost my phone", r"broke my phone",
        r"coucou (maman|papa)", r"(mon|c'est mon) nouveau num[ée]ro", r"j'ai (perdu|cass[ée]) mon t[ée]l[ée]phone"]),
}

CLICKFIX_CMD = re.compile(r"\b(powershell|pwsh|mshta|cmd(\.exe)?|curl|bash|osascript)\b", re.I)
CLICKFIX_HOW = re.compile(
    r"(win(dows)?\s*(key)?\s*\+\s*r|windows key|ctrl\s*\+\s*v|cmd\s*\+\s*(space|v)|press\s+win|"
    r"open (the )?(run|terminal)|paste (it|the command|this)|touche windows|collez|coller la commande|"
    r"ouvrez le terminal|verify you are (a )?human|i'?m not a robot|je ne suis pas un robot)", re.I)


SCAM_WINDOW = 2000          # les signes d'arnaque doivent être proches (les messages d'arnaque sont courts)
TEXT_LIMIT = 2_000_000      # les contrôles de texte et de liens lisent les 2 premiers millions de caractères


def _best_window(text: str) -> dict[str, tuple[str, int, str]]:
    """Trouve le passage d'environ 2000 caractères qui contient le plus de signes
    d'arnaque, pour ne pas signaler un long manuel qui contient des mots épars."""
    matches = []
    for key, (desc, weight, patterns) in SCAM_SIGNS.items():
        for p in patterns:
            for m in re.finditer(p, text):
                matches.append((m.start(), key, m.group(0)))
                if len(matches) > 5000:
                    break
    matches.sort()
    best: dict[str, tuple[str, int, str]] = {}
    best_score = 0
    j = 0
    for i in range(len(matches)):
        while matches[i][0] - matches[j][0] > SCAM_WINDOW:
            j += 1
        window: dict[str, tuple[str, int, str]] = {}
        for pos, key, found in matches[j:i + 1]:
            desc, weight, _ = SCAM_SIGNS[key]
            window.setdefault(key, (desc, weight, found))
        score = sum(w for _, w, _ in window.values())
        if score > best_score:
            best, best_score = window, score
    return best


def check_scam_text(ctx, text: str, link_score: int, source: str = SRC) -> None:
    text = text[:TEXT_LIMIT]
    low = text.lower()

    cmd_pos = [m.start() for m in CLICKFIX_CMD.finditer(text)][:500]
    how_pos = [m.start() for m in CLICKFIX_HOW.finditer(text)][:500]
    if any(abs(a - b) < 1500 for a in cmd_pos for b in how_pos):
        ctx.add(Level.DANGER, "On vous demande de coller une commande dans votre ordinateur",
                "Le texte vous demande d'ouvrir une fenêtre de commande et d'y coller quelque "
                "chose. Aucune vraie entreprise, aucun vrai site, aucune « vérification "
                "anti-robot » ne demande cela. C'est une arnaque qui installe des virus.", source)

    hits = _best_window(low)
    if not hits:
        return
    score = sum(w for _, w, _ in hits.values())
    signs = [d for d, _, _ in hits.values()]
    tech = "Expressions trouvées : " + ", ".join(f"« {m} »" for _, _, m in hits.values())
    sign_text = " ; ".join(signs)
    if score >= 3 or (score >= 2 and link_score >= 2):
        ctx.add(Level.DANGER, "Cela ressemble à un message d'arnaque",
                f"Plusieurs signes classiques d'arnaque ont été trouvés : {sign_text}. Les "
                "vraies banques, administrations et entreprises ne demandent jamais de mot de "
                "passe, de numéro de carte ou de paiement de cette façon.", source, tech)
    elif score >= 2:
        ctx.add(Level.WARNING, "Ce message présente des signes d'arnaque",
                f"Signes trouvés : {sign_text}. Soyez très prudent. En cas de doute, contactez "
                "l'organisme avec le numéro de téléphone ou le site que vous connaissez déjà, "
                "pas avec ceux du message.", source, tech)
    elif link_score >= 1:
        ctx.add(Level.NOTICE, "Ce message contient une formule courante d'arnaque",
                f"Il {sign_text.removeprefix('il ')}. Cela seul ne prouve pas une arnaque, mais "
                "restez prudent avec ses liens.", source, tech)


# --------------------------------------------------------------------------- HTML

class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[str] = []
        self.password_fields = 0
        self.card_fields = 0
        self.links: list[tuple[str, str]] = []      # (href, texte visible)
        self.urls: list[str] = []
        self.scripts: list[str] = []
        self.meta_refresh: list[str] = []
        self.hidden_iframes = 0
        self.event_handlers = 0
        self.text_parts: list[str] = []
        self._in_script = False
        self._in_style = False
        self._a_href: str | None = None
        self._a_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if any(k.startswith("on") for k in a):
            self.event_handlers += 1
        for key in ("href", "src", "action", "data", "xlink:href"):
            if a.get(key, "").lower().startswith(("http", "//", "www.", "javascript:", "file:")):
                self.urls.append(a[key])
        if tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input":
            kind = a.get("type", "").lower()
            label = " ".join(a.get(k, "") for k in ("name", "id", "placeholder", "autocomplete")).lower()
            if kind == "password":
                self.password_fields += 1
            if re.search(r"card|cvv|cvc|cc-?num|iban|expir|carte|cryptogramme", label):
                self.card_fields += 1
        elif tag == "a":
            self._a_href, self._a_text = a.get("href", ""), []
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.scripts.append(f"(script externe : {a['src']})")
        elif tag == "style":
            self._in_style = True
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh.append(a.get("content", ""))
        elif tag == "iframe":
            style = a.get("style", "").replace(" ", "").lower()
            if a.get("width") in ("0", "1") or a.get("height") in ("0", "1") \
                    or "display:none" in style or "visibility:hidden" in style:
                self.hidden_iframes += 1

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        elif tag == "a" and self._a_href is not None:
            self.links.append((self._a_href, " ".join(self._a_text).strip()))
            self._a_href = None

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)
        elif not self._in_style:
            self.text_parts.append(data)
            if self._a_href is not None:
                self._a_text.append(data)

    @property
    def visible_text(self) -> str:
        return re.sub(r"\s+", " ", " ".join(self.text_parts))


OBFUSCATION = re.compile(
    r"(eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode|function\s*\(p,a,c,k,e)|"
    r"document\.write\s*\(\s*(unescape|atob)|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){30,}|"
    r"String\.fromCharCode\((\s*\d+\s*,){40,})", re.I)
SMUGGLING = re.compile(r"(msSaveOrOpenBlob|createObjectURL)", re.I)
REDIRECT = re.compile(r"(window\.)?location(\.href)?\s*=|location\.replace\(|window\.open\(", re.I)
LONG_B64 = re.compile(r"[A-Za-z0-9+/]{3000,}={0,2}")


def check_html(ctx, html: str, source: str = SRC, where: str = "") -> int:
    html = html[:TEXT_LIMIT * 2]
    page = _Page()
    try:
        page.feed(html)
        page.close()
    except Exception:
        pass
    script = "\n".join(page.scripts)

    # fausse page de connexion / de paiement
    external_forms = [f for f in page.forms if f.lower().startswith(("http", "//"))]
    if page.password_fields or page.card_fields:
        what = "mot de passe" if page.password_fields else "carte ou coordonnées bancaires"
        if external_forms or SMUGGLING.search(script) or "fetch(" in script or "XMLHttpRequest" in script:
            ctx.add(Level.DANGER, f"Une fausse page de connexion{where}",
                    f"Cette page demande votre {what} et l'envoie à un site sur Internet. Les "
                    "pages de connexion envoyées en pièce jointe servent presque toujours à "
                    "voler des mots de passe.",
                    source, "Destinations du formulaire : " + ", ".join(external_forms[:5]))
        else:
            ctx.add(Level.WARNING, f"Cette page demande votre {'mot de passe' if page.password_fields else 'carte bancaire'}{where}",
                    "Ne tapez jamais de mot de passe ni de numéro de carte dans une page reçue "
                    "par e-mail ou téléchargée. Allez plutôt vous-même sur le vrai site.", source)

    if SMUGGLING.search(script) and (LONG_B64.search(script) or "atob(" in script):
        ctx.add(Level.DANGER, f"La page fabrique et télécharge un fichier en secret{where}",
                "Cette page contient un fichier caché qu'elle crée et télécharge à l'ouverture "
                "(« HTML smuggling »). Les pirates s'en servent pour faire passer des virus à "
                "travers les filtres des messageries.", source)
    elif OBFUSCATION.search(script):
        ctx.add(Level.WARNING, f"La page contient du code déguisé{where}",
                "Le code de cette page est volontairement brouillé pour cacher ce qu'il fait. "
                "Les pages web honnêtes en ont rarement besoin.", source,
                OBFUSCATION.search(script).group(0)[:200])
    elif script.strip():
        ctx.add(Level.INFO, "La page contient du code (JavaScript)",
                "La plupart des pages web contiennent du code ; cela seul est normal.", source)

    for content in page.meta_refresh:
        m = re.search(r"url\s*=\s*['\"]?([^'\" >]+)", content, re.I)
        if m and m.group(1).lower().startswith(("http", "//")):
            ctx.add(Level.WARNING, f"La page vous envoie automatiquement vers un autre site{where}",
                    "Dès son ouverture, cette page redirige vers un site sur Internet. Les "
                    "pièces jointes d'hameçonnage font souvent cela pour atteindre une fausse "
                    "page de connexion.", source, f"Destination : {m.group(1)[:200]}")
            page.urls.append(m.group(1))
    if REDIRECT.search(script) and not page.meta_refresh:
        ctx.add(Level.INFO, "La page peut vous envoyer vers un autre site",
                "Le code de la page peut ouvrir une autre adresse web.", source)
    if page.hidden_iframes:
        ctx.add(Level.WARNING, f"La page charge un site invisible{where}",
                "Cette page contient un cadre caché qui charge discrètement un autre site.", source)

    # texte de lien mensonger : <a href="pirate.com">https://www.paypal.com</a>
    for href, text in page.links:
        shown = URL_IN_TEXT.search(text or "")
        if not shown or not href.lower().startswith("http"):
            continue
        shown_host = (urlsplit(shown.group(0) if "://" in shown.group(0) else "http://" + shown.group(0)).hostname or "").lower()
        real_host = (urlsplit(href).hostname or "").lower()
        if any(_host_matches(real_host, w) for w in WRAPPERS) and shown_host in href.lower():
            continue
        if shown_host and real_host and not (_host_matches(real_host, shown_host.removeprefix("www."))
                                             or _host_matches(shown_host, real_host.removeprefix("www."))):
            ctx.add(Level.DANGER, f"Un lien qui ment sur sa destination{where}",
                    f"Le lien affiche « {shown_host} » mais mène en réalité à « {real_host} ». "
                    "C'est une ruse classique d'hameçonnage.", source, f"href={href[:200]}")
            break

    urls = page.urls + [h for h, _ in page.links if h]
    urls += URL_IN_TEXT.findall(page.visible_text)
    link_score = check_urls(ctx, urls, page.visible_text, source, where)
    check_scam_text(ctx, page.visible_text + "\n" + script[:20000], link_score, source)
    return link_score


# --------------------------------------------------------------------------- SVG

def check_svg(ctx, text: str) -> None:
    low = text.lower()
    has_script = "<script" in low or re.search(r"\son\w+\s*=", low) or "javascript:" in low
    if has_script and re.search(r"location|window\.open|atob|eval|fetch|document\.write|"
                                r"createobjecturl|innerhtml", low):
        ctx.add(Level.DANGER, "Un dessin (SVG) qui exécute du code caché",
                "Ce fichier image contient du code qui peut ouvrir des sites ou fabriquer "
                "d'autres fichiers quand vous l'ouvrez. Les fausses pièces jointes SVG sont "
                "très utilisées pour voler des mots de passe.", SRC)
    elif has_script:
        ctx.add(Level.WARNING, "Un dessin (SVG) qui contient du code",
                "Les images SVG peuvent contenir du code. Les images normales n'en ont pas "
                "besoin.", SRC)
    if "<foreignobject" in low and ("<form" in low or "<iframe" in low or "<input" in low):
        ctx.add(Level.WARNING, "Un dessin (SVG) qui contient un formulaire ou une page web",
                "Cette image cache un formulaire web, qui peut servir à voler des mots de passe.", SRC)
    check_html(ctx, text, where=" (dans le dessin)")


# --------------------------------------------------------------------------- e-mail

def check_email(ctx) -> None:
    msg = email.message_from_bytes(ctx.data, policy=policy.default)
    from_hdr = str(msg.get("From", ""))
    reply_hdr = str(msg.get("Reply-To", ""))
    m = re.search(r"@([\w.\-]+)", from_hdr)
    from_domain = m.group(1).lower() if m else ""
    display = from_hdr.split("<")[0].strip().strip('"')

    brand = brand_in_name(display.lower())
    if brand and from_domain and not any(_host_matches(from_domain, d) for d in BRANDS[brand]):
        ctx.add(Level.DANGER, f"L'expéditeur se fait passer pour {brand_name(brand)}",
                f"Le nom de l'expéditeur indique « {display} », mais l'e-mail vient en réalité "
                f"de « {from_domain} », qui n'appartient pas à {brand_name(brand)}.", SRC,
                f"De : {from_hdr}")
    else:
        if from_domain and impersonated_brand(from_domain):
            ctx.add(Level.DANGER, "L'adresse de l'expéditeur imite une entreprise connue",
                    f"L'e-mail vient de « {from_domain} », une adresse qui imite une vraie.", SRC,
                    f"De : {from_hdr}")

    m2 = re.search(r"@([\w.\-]+)", reply_hdr)
    if m2 and from_domain and m2.group(1).lower() != from_domain:
        ctx.add(Level.NOTICE, "Votre réponse partirait vers une autre adresse",
                f"L'e-mail vient de « {from_domain} », mais votre réponse partirait vers "
                f"« {m2.group(1).lower()} ». Les escrocs font cela pour recevoir vos réponses.",
                SRC, f"Répondre à : {reply_hdr}")

    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results", []) or []).lower()
    if re.search(r"(spf|dkim|dmarc)=(fail|softfail)", auth):
        ctx.add(Level.WARNING, "L'expéditeur n'a pas pu être vérifié",
                "La messagerie n'a pas pu confirmer que ce message vient vraiment de l'adresse "
                "affichée. L'expéditeur est peut-être falsifié.", SRC, auth[:500])

    body_text, body_html = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        ctype = part.get_content_type()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            ctx.engine.scan_embedded(ctx, filename or "piece_jointe", payload, "Pièce jointe")
            continue
        try:
            content = part.get_content()
        except Exception:
            content = (part.get_payload(decode=True) or b"").decode("latin-1", "replace")
        if ctype == "text/html":
            body_html.append(str(content))
        elif ctype.startswith("text/"):
            body_text.append(str(content))

    subject = str(msg.get("Subject", ""))
    link_score = 0
    for h in body_html:
        link_score += check_html(ctx, h, where=" dans l'e-mail")
    plain = subject + "\n" + "\n".join(body_text)
    link_score += check_urls(ctx, URL_IN_TEXT.findall(plain), plain, SRC, "dans l'e-mail")
    if not body_html:
        check_scam_text(ctx, plain, link_score)
    else:
        check_scam_text(ctx, subject, link_score)


# --------------------------------------------------------------------------- point d'entrée

def scan(ctx) -> None:
    fam = ctx.family
    if fam == "email":
        check_email(ctx)
        return
    text = ctx.text()
    if fam == "svg":
        check_svg(ctx, text)
    elif fam in ("html",) or (fam == "xml" and "<html" in text[:5000].lower()):
        check_html(ctx, text)
    else:
        text = text[:TEXT_LIMIT]
        urls = URL_IN_TEXT.findall(text)
        link_score = check_urls(ctx, urls, text)
        check_scam_text(ctx, text, link_score)

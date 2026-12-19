"""Dosya içeriğini yerel olarak denetler: gerçek tür, uzantı uyuşmazlığı, ikili uzantı,
PDF etkin içerik, Office makroları ve arşivdeki programlar.

Bu bir antivirüs değildir; yalnızca bilinen şüpheli işaretleri gösterir. Dosya hiçbir
zaman çalıştırılmaz veya açılmaz; yalnızca bayt olarak okunur.
"""

from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

from batcave.i18n import tr

READ_CHUNK = 1024 * 1024
SCAN_LIMIT = 64 * 1024 * 1024
ZIP_ENTRY_LIMIT = 5000
RTLO = "\u202e"

EXECUTABLE_EXTS = frozenset({
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "dll", "cpl", "js", "jse", "vbs",
    "vbe", "wsf", "wsh", "ps1", "psm1", "hta", "lnk", "jar", "reg", "sh", "run", "appimage",
    "deb", "rpm", "apk", "elf", "bin", "iso", "img", "vhd", "vhdx", "url", "scf", "inf",
})
DOCUMENT_EXTS = frozenset({
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "odt", "ods",
    "odp", "rtf", "txt", "csv", "jpg", "jpeg", "png", "gif", "bmp", "webp", "mp3", "mp4",
    "avi", "mkv", "mov", "wav", "zip", "rar", "7z", "html", "htm",
})
MACRO_OOXML_EXTS = frozenset({"docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlam", "ppam"})


class Level(IntEnum):
    INFO = 0
    WARNING = 1
    DANGER = 2


@dataclass(frozen=True, slots=True)
class Finding:
    level: Level
    title: str
    detail: str = ""


@dataclass(slots=True)
class FileReport:
    path: Path
    size: int
    sha256: str
    md5: str
    kind: str
    kind_label: str
    extension: str
    scanned_bytes: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def level(self) -> Level:
        return max((f.level for f in self.findings), default=Level.INFO)


@dataclass(frozen=True, slots=True)
class _Magic:
    kind: str
    label: str
    offset: int
    signature: bytes
    extensions: frozenset[str]


_MAGICS = (
    _Magic("pdf", "PDF", 0, b"%PDF-", frozenset({"pdf", "ai"})),
    _Magic("pe", tr("Windows programı (PE)"), 0, b"MZ",
           frozenset({"exe", "dll", "scr", "com", "sys", "cpl", "ocx", "efi", "msstyles", "mui"})),
    _Magic("elf", tr("Linux programı (ELF)"), 0, b"\x7fELF",
           frozenset({"", "so", "elf", "bin", "run", "o", "ko", "appimage"})),
    _Magic("macho", tr("macOS programı (Mach-O)"), 0, b"\xcf\xfa\xed\xfe",
           frozenset({"", "dylib"})),
    _Magic("macho", tr("macOS programı (Mach-O)"), 0, b"\xca\xfe\xba\xbe",
           frozenset({"", "class"})),
    _Magic("ole", tr("Eski Office / MSI belgesi (OLE)"), 0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
           frozenset({"doc", "xls", "ppt", "msi", "msg", "dot", "xlt", "pot", "pub", "vsd"})),
    _Magic("zip", tr("ZIP arşivi"), 0, b"PK\x03\x04",
           frozenset({"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotx", "dotm",
                      "xltx", "xltm", "potx", "potm", "xlam", "ppam", "odt", "ods", "odp",
                      "jar", "apk", "epub", "xpi", "vsix", "nupkg", "whl", "aab", "ipa",
                      "kmz", "3mf", "msix", "appx"})),
    _Magic("zip", tr("ZIP arşivi (boş)"), 0, b"PK\x05\x06", frozenset({"zip"})),
    _Magic("rar", tr("RAR arşivi"), 0, b"Rar!\x1a\x07", frozenset({"rar"})),
    _Magic("7z", tr("7-Zip arşivi"), 0, b"7z\xbc\xaf\x27\x1c", frozenset({"7z"})),
    _Magic("gzip", tr("GZIP arşivi"), 0, b"\x1f\x8b", frozenset({"gz", "tgz"})),
    _Magic("png", "PNG", 0, b"\x89PNG\r\n\x1a\n", frozenset({"png"})),
    _Magic("jpeg", "JPEG", 0, b"\xff\xd8\xff", frozenset({"jpg", "jpeg", "jpe", "jfif"})),
    _Magic("gif", "GIF", 0, b"GIF8", frozenset({"gif"})),
    _Magic("rtf", "RTF", 0, b"{\\rtf", frozenset({"rtf", "doc"})),
    _Magic("iso", tr("Disk görüntüsü (ISO)"), 0x8001, b"CD001", frozenset({"iso", "img"})),
    _Magic("lnk", tr("Windows kısayolu (LNK)"), 0, b"L\x00\x00\x00\x01\x14\x02\x00",
           frozenset({"lnk"})),
    _Magic("script", tr("Betik (#!)"), 0, b"#!", frozenset({"sh", "py", "pl", "rb", "bash", ""})),
    _Magic("mp4", tr("Video (MP4/MOV)"), 4, b"ftyp", frozenset({"mp4", "m4v", "m4a", "mov", "3gp",
                                                               "heic", "avif"})),
)

_EXECUTABLE_KINDS = frozenset({"pe", "elf", "macho", "lnk", "script"})

_PDF_RISKS = (
    ("/JavaScript", Level.DANGER, tr("PDF içinde JavaScript var"),
     tr("Açıldığında kod çalıştırabilir; normal belgelerde nadiren bulunur.")),
    ("/JS", Level.DANGER, tr("PDF içinde JavaScript var"),
     tr("Açıldığında kod çalıştırabilir; normal belgelerde nadiren bulunur.")),
    ("/Launch", Level.DANGER, tr("PDF program başlatmaya çalışıyor"),
     tr("/Launch eylemi bilgisayarda bir dosya veya program açabilir.")),
    ("/OpenAction", Level.WARNING, tr("PDF açılınca otomatik eylem çalıştırıyor"),
     tr("Belge açıldığında bir eylem tetiklenir (çoğu zaman yalnızca sayfaya gitmedir).")),
    ("/AA", Level.WARNING, tr("PDF'de otomatik tetiklenen eylemler var"),
     tr("Sayfa açılması gibi olaylarda eylem çalışır.")),
    ("/EmbeddedFile", Level.WARNING, tr("PDF içinde gömülü dosya var"),
     tr("Belgenin içine başka bir dosya eklenmiş.")),
    ("/RichMedia", Level.WARNING, tr("PDF içinde zengin medya (Flash vb.) var"), ""),
    ("/XFA", Level.INFO, tr("PDF'de XFA formu var"), ""),
    ("/SubmitForm", Level.INFO, tr("PDF form verisini dışarı gönderebilir"), ""),
)
_PDF_NAME = re.compile(rb"/(?:[A-Za-z0-9]|#[0-9A-Fa-f]{2})+")
_HEX = re.compile(rb"#([0-9A-Fa-f]{2})")
_OLE_VBA = ("_VBA_PROJECT".encode("utf-16-le"), b"VBA_PROJECT", "Macros".encode("utf-16-le"))


def _suffixes(name: str) -> list[str]:
    parts = name.lower().split(".")
    return [p.strip() for p in parts[1:]] if len(parts) > 1 else []


def detect(head: bytes) -> _Magic | None:
    for m in _MAGICS:
        if head[m.offset:m.offset + len(m.signature)] == m.signature:
            return m
    return None


def _looks_like_text(head: bytes) -> bool:
    if not head:
        return False
    sample = head[:4096]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95
    return True


def _name_findings(name: str) -> list[Finding]:
    out = []
    if RTLO in name:
        out.append(Finding(Level.DANGER, tr("Dosya adında yön değiştiren gizli karakter var"),
                           tr("Sağdan sola karakteri (U+202E) gerçek uzantıyı gizlemek için "
                              "kullanılır.")))
    sfx = _suffixes(name.replace(RTLO, ""))
    if len(sfx) >= 2 and sfx[-1] in EXECUTABLE_EXTS and sfx[-2] in DOCUMENT_EXTS:
        out.append(Finding(Level.DANGER, tr("İkili uzantı: .{a}.{b}", a=sfx[-2], b=sfx[-1]),
                           tr("Belge gibi görünen ama aslında çalıştırılabilir bir dosya.")))
    return out


def _pdf_findings(data: bytes) -> list[Finding]:
    risky = {t.encode() for t, *_ in _PDF_RISKS}
    names: set[bytes] = set()
    hidden = False
    for m in _PDF_NAME.finditer(data):
        raw = m.group(0)
        name = _HEX.sub(lambda h: bytes([int(h.group(1), 16)]), raw)
        names.add(name)
        hidden = hidden or (name != raw and name in risky)
    out, seen = [], set()
    for token, level, title, detail in _PDF_RISKS:
        if token.encode() in names and title not in seen:
            seen.add(title)
            out.append(Finding(level, title, detail))
    if data.count(b"%PDF-") > 1 or data.count(b"%%EOF") > 3:
        out.append(Finding(Level.INFO, tr("PDF birden çok kez güncellenmiş"),
                           tr("Belge sonradan değiştirilmiş; tek başına zararlı değildir.")))
    if hidden:
        out.append(Finding(Level.DANGER, tr("PDF'de gizlenmiş anahtar kelimeler var"),
                           tr("Riskli komut adları #xx kodlamasıyla saklanmış.")))
    return out


def _zip_findings(path: Path, ext: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()[:ZIP_ENTRY_LIMIT]
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return [Finding(Level.WARNING, tr("Arşiv okunamadı"), str(exc))]
    names = [i.filename for i in infos]
    lower = [n.lower() for n in names]
    if any(n.endswith("vbaproject.bin") for n in lower) or ext in MACRO_OOXML_EXTS:
        out.append(Finding(Level.WARNING, tr("Belgede makro var"),
                           tr("Makrolar etkinleştirilirse kod çalıştırabilir.")))
    execs = [n for n in names if _suffixes(n.rsplit("/", 1)[-1])[-1:]
             and _suffixes(n.rsplit("/", 1)[-1])[-1] in EXECUTABLE_EXTS]
    if execs and ext not in {"jar", "apk", "msix", "appx", "nupkg", "whl", "vsix", "xpi", "aab",
                             "ipa"}:
        out.append(Finding(Level.WARNING, tr("Arşivde çalıştırılabilir dosya var"),
                           ", ".join(execs[:5]) + (" …" if len(execs) > 5 else "")))
    if any(i.flag_bits & 0x1 for i in infos):
        out.append(Finding(Level.WARNING, tr("Arşivde şifreli dosya var"),
                           tr("Şifreli içerik denetlenemez; zararlı yazılımlar taramadan "
                              "kaçmak için sık kullanır.")))
    if any(n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/") for n in names):
        out.append(Finding(Level.DANGER, tr("Arşivde klasör dışına yazmaya çalışan yol var"),
                           tr("'../' içeren adlar açıldığında başka klasörlere dosya yazabilir.")))
    if any(n.endswith((".docx", ".xlsx", ".pptx")) for n in lower) and ext == "zip":
        out.append(Finding(Level.INFO, tr("Arşivin içinde Office belgeleri var"), ""))
    return out


def _ole_findings(data: bytes, ext: str) -> list[Finding]:
    if any(sig in data for sig in _OLE_VBA):
        return [Finding(Level.WARNING, tr("Belgede makro var"),
                        tr("Makrolar etkinleştirilirse kod çalıştırabilir."))]
    if ext == "msi":
        return [Finding(Level.WARNING, tr("Windows yükleyici paketi (MSI)"),
                        tr("Açıldığında program kurar."))]
    return []


def inspect(path: Path) -> FileReport:
    """Dosyayı yalnızca okuyarak denetler. Dosya çalıştırılmaz."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(tr("Dosya bulunamadı: {path}", path=path))
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    kept = bytearray()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(READ_CHUNK):
            sha.update(chunk)
            md5.update(chunk)
            size += len(chunk)
            if len(kept) < SCAN_LIMIT:
                kept += chunk[:SCAN_LIMIT - len(kept)]
    data = bytes(kept)
    sfx = _suffixes(path.name.replace(RTLO, ""))
    ext = sfx[-1] if sfx else ""
    magic = detect(data[:0x8010])
    if magic is not None:
        kind, label = magic.kind, magic.label
    elif _looks_like_text(data):
        kind, label = "text", tr("Metin")
    elif not data:
        kind, label = "empty", tr("Boş dosya")
    else:
        kind, label = "unknown", tr("Tanınmayan biçim")
    findings = _name_findings(path.name)
    if magic is not None and ext and ext not in magic.extensions:
        level = Level.DANGER if kind in _EXECUTABLE_KINDS else Level.WARNING
        findings.append(Finding(level, tr("Uzantı ile içerik uyuşmuyor"),
                                tr("Adı .{ext} ama içeriği {label}.", ext=ext, label=label)))
    elif magic is None and ext in {"pdf", "docx", "xlsx", "pptx", "png", "jpg", "jpeg", "gif",
                                   "zip", "exe", "doc", "xls"} and kind != "empty":
        findings.append(Finding(Level.WARNING, tr("İçerik beklenen biçimde değil"),
                                tr("Adı .{ext} ama içerik bu biçimin imzasını taşımıyor "
                                   "({label}).", ext=ext, label=label)))
    if kind in _EXECUTABLE_KINDS and not any(f.level is Level.DANGER for f in findings):
        findings.append(Finding(Level.WARNING, tr("Çalıştırılabilir dosya"),
                                tr("Açıldığında bilgisayarda kod çalışır. Yalnızca güvendiğiniz "
                                   "kaynaktan geldiyse açın.")))
    if kind == "pdf" or (ext == "pdf" and b"%PDF-" in data[:1024]):
        findings += _pdf_findings(data)
    elif kind == "zip":
        findings += _zip_findings(path, ext)
    elif kind == "ole":
        findings += _ole_findings(data, ext)
    elif kind == "rtf" and b"\\object" in data and b"\\objdata" in data:
        findings.append(Finding(Level.WARNING, tr("RTF içinde gömülü nesne var"),
                                tr("Gömülü nesneler eski Office açıklarında sık kullanılır.")))
    if size > len(data):
        findings.append(Finding(Level.INFO, tr("Dosyanın yalnızca ilk {mb} MB'ı içerik için "
                                               "tarandı", mb=SCAN_LIMIT // (1024 * 1024)),
                                tr("Parmak izleri dosyanın tamamından hesaplandı.")))
    return FileReport(path, size, sha.hexdigest(), md5.hexdigest(), kind, label, ext,
                      len(data), findings)

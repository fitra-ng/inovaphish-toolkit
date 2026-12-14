"""Explainable rule-based detection of Indonesian-language phishing messages.

The detector is deliberately transparent: every point in the score comes
from a named signal with textual evidence taken from the input. It is a
baseline and triage aid, not a replacement for sender authentication,
URL reputation services, or a trained classifier.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from urllib.parse import urlparse

MODEL_ID = "inovaphish-rules-v1"
THRESHOLD_PHISHING = 70.0
THRESHOLD_SUSPICIOUS = 40.0
MAX_SCORE = 100.0

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|www\.[^\s<>\"']+|"
    r"\b(?:bit\.ly|tinyurl\.com|s\.id|gg\.gg|t\.co|cutt\.ly|is\.gd|rb\.gy|"
    r"ow\.ly|buff\.ly|rebrand\.ly|bl\.ink|tiny\.cc|shorturl\.at|v\.gd)/[^\s<>\"']+",
    re.IGNORECASE,
)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "s.id", "gg.gg", "t.co", "cutt.ly", "is.gd",
    "rb.gy", "ow.ly", "buff.ly", "rebrand.ly", "bl.ink", "tiny.cc",
    "shorturl.at", "v.gd",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "buzz", "live", "online", "site",
    "fun", "icu", "cyou",
}

SIGNALS: dict[str, tuple[float, str]] = {
    "short_url": (25.0, "Suspicious or shortened URL"),
    "time_pressure": (20.0, "Time pressure"),
    "otp_credential": (25.0, "OTP or credential request"),
    "impersonation": (20.0, "Institution impersonation"),
    "attachment_download": (15.0, "Attachment or download request"),
    "sender_mismatch": (15.0, "Sender/content mismatch"),
    "prize_promise": (15.0, "Prize promise"),
    "blocking_threat": (20.0, "Account-blocking threat"),
}

PATTERNS: dict[str, list[str]] = {
    "time_pressure": [
        r"dalam\s+1\s*x\s*24\s+jam", r"dalam\s+24\s+jam", r"sekarang juga",
        r"hari ini juga", r"secepatnya", r"batas waktu", r"sebelum terlambat",
        r"sebelum ditutup", r"sebelum berakhir", r"terakhir hari ini",
        r"waktu terbatas", r"hanya hari ini", r"dalam waktu\s+\d+\s*(?:jam|menit)",
        r"akan berakhir", r"segera berakhir", r"kedaluwarsa", r"kadaluwarsa",
        r"jangan tunda", r"segera",
        # Indonesian-English code-mixing
        r"urgent", r"immediately", r"act now", r"expires? today",
        r"within\s+24\s+hours", r"limited time",
    ],
    "otp_credential": [
        r"masukkan kode otp", r"masukkan otp", r"berikan kode otp",
        r"beritahukan kode otp", r"sebutkan kode otp", r"kirim(?:kan)? kode otp",
        r"isi(?:kan)? kode otp", r"verifikasi(?: kode)? otp",
        r"konfirmasi(?: kode)? otp", r"masukkan kode verifikasi",
        r"masukkan kata sandi", r"masukkan password", r"masukkan pin",
        r"masukkan username dan password", r"masukkan data login",
        r"masukkan kode keamanan", r"verifikasi akun anda",
        r"konfirmasi data login", r"minta kode otp",
        # Indonesian-English code-mixing
        r"verify your account", r"verify akun", r"enter (?:the )?otp",
        r"enter your (?:password|pin)", r"share (?:the )?otp",
        r"confirm your (?:account|identity|login)",
    ],
    "prize_promise": [
        r"selamat anda menang", r"anda memenangkan", r"anda menang",
        r"memenangkan hadiah", r"klaim hadiah", r"klaim bonus",
        r"mendapatkan (?:hadiah|iphone|motor|mobil|uang)", r"menang undian",
        r"terpilih sebagai pemenang", r"pemenang undian",
        r"hadiah", r"pemenang", r"bonus", r"gratis",
        r"you (?:have )?won", r"claim your (?:prize|reward|bonus)",
    ],
    "blocking_threat": [
        r"akan diblokir", r"akun diblokir", r"rekening diblokir",
        r"pemblokiran", r"akan ditutup", r"akun anda akan ditutup",
        r"layanan dihentikan", r"rekening dibekukan", r"akun dinonaktifkan",
        r"terblokir", r"diblokir", r"blokir akun", r"penutupan akun",
        r"akun akan dihapus", r"akun anda akan dibekukan",
        r"account (?:will be|has been) (?:blocked|suspended|closed)",
        r"akun (?:will be|akan) (?:blocked|diblokir)",
    ],
    "attachment_download": [
        r"unduh (?:lampiran|aplikasi|file|dokumen|formulir|di|sekarang)",
        r"install aplikasi", r"instal aplikasi", r"pasang aplikasi",
        r"lampiran", r"download", r"unduh",
        r"click (?:the )?link", r"klik link", r"open (?:the )?attachment",
    ],
}

# Institutions frequently impersonated in Indonesian phishing, mapped to
# their official domains. Heuristic demo data: official domains can change,
# and a matching domain alone does not prove a message is legitimate.
INSTITUTIONS: dict[str, list[str]] = {
    "Bank Mandiri": ["bankmandiri.co.id"],
    "CIMB Niaga": ["cimbniaga.co.id"],
    "Pos Indonesia": ["posindonesia.co.id"],
    "BCA": ["bca.co.id"],
    "BRI": ["bri.co.id"],
    "Mandiri": ["bankmandiri.co.id"],
    "BNI": ["bni.co.id"],
    "Danamon": ["danamon.co.id"],
    "Permata": ["permatabank.com"],
    "BTN": ["btn.co.id"],
    "BSI": ["bsi.co.id"],
    "Telkomsel": ["telkomsel.com"],
    "Indosat": ["indosat.com"],
    "XL": ["xl.co.id"],
    "Tri": ["three.co.id"],
    "GoPay": ["gojek.com"],
    "Gojek": ["gojek.com"],
    "OVO": ["ovo.id"],
    "DANA": ["dana.id"],
    "Shopee": ["shopee.co.id"],
    "Tokopedia": ["tokopedia.com"],
    "Lazada": ["lazada.co.id"],
    "Bukalapak": ["bukalapak.com"],
    "PLN": ["pln.co.id"],
    "BPJS": ["bpjs-kesehatan.go.id", "bpjs.go.id"],
    "Polri": ["polri.go.id"],
    "Kemenkeu": ["kemenkeu.go.id"],
    "DJP": ["pajak.go.id"],
    "Dukcapil": ["dukcapil.kemendagri.go.id"],
    "JNE": ["jne.co.id"],
    "J&T": ["jet.co.id"],
    "SiCepat": ["sicepat.com"],
    "AnterAja": ["anteraja.id"],
}

INDONESIAN_WORDS = {
    "yang", "dan", "di", "ke", "dari", "untuk", "dengan", "adalah", "ini",
    "itu", "anda", "kamu", "saya", "kami", "kita", "tidak", "jangan", "akan",
    "sudah", "telah", "dalam", "pada", "oleh", "sebagai", "atau", "jika",
    "karena", "agar", "supaya", "segera", "harap", "mohon", "terima",
    "kasih", "silakan", "silahkan", "klik", "tautan", "akun", "kode",
    "verifikasi", "pembayaran", "tagihan", "selamat", "menang", "blokir",
    "telepon", "nomor", "pesan", "kirim", "masukkan", "berikan", "bapak",
    "ibu", "pelanggan", "nasabah", "hadiah", "gratis", "unduh", "bank",
    "resmi", "penting", "hari", "jam", "bulan", "tahun", "rupiah",
    "indonesia", "proses", "periksa", "amankan", "waspada", "penipuan",
    "palsu", "tolong", "hubungi", "layanan", "wajib", "sebelum", "setelah",
    "ketika", "saat", "masih", "juga", "saja", "hanya", "semua", "dapat",
    "bisa", "harus", "perlu", "maaf", "ayo", "mari", "yuk",
}


@dataclass(frozen=True)
class Signal:
    code: str
    label: str
    weight: float
    evidence: str


@dataclass(frozen=True)
class Analysis:
    score: float
    label: str
    signals: list[Signal]
    explanation: str
    model_id: str = MODEL_ID
    threshold: float = THRESHOLD_PHISHING

    def to_dict(self) -> dict:
        data = asdict(self)
        return data


def label_for_score(score: float) -> str:
    if score >= THRESHOLD_PHISHING:
        return "phishing"
    if score >= THRESHOLD_SUSPICIOUS:
        return "suspicious"
    return "legitimate"


def is_indonesian(text: str, min_words: int = 4) -> bool:
    """Heuristic Indonesian-language check based on common words.

    Short texts are not judged. Indonesian-English code-mixed text still
    counts as Indonesian when its Indonesian words are present.
    """
    without_urls = URL_PATTERN.sub(" ", text)
    words = re.findall(r"[^\W\d_]+", without_urls.lower(), flags=re.UNICODE)
    if len(words) < min_words:
        return True
    return any(word in INDONESIAN_WORDS for word in words)


def extract_urls(text: str) -> list[str]:
    urls = []
    for raw in URL_PATTERN.findall(text):
        url = raw.rstrip(".,;:!?)\'\"")
        if url not in urls:
            urls.append(url)
    return urls


def _host_of(url: str) -> str | None:
    candidate = url if url.lower().startswith("http") else f"http://{url}"
    host = urlparse(candidate).hostname
    return host.lower() if host else None


def _is_ip(host: str) -> bool:
    parts = host.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _detect_suspicious_url(urls: list[str]) -> str | None:
    for url in urls:
        host = _host_of(url)
        if host is None:
            continue
        if host in URL_SHORTENERS or _is_ip(host) or "@" in url:
            return url
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            return url
    return None


def _match_first(text: str, patterns: list[str]) -> str | None:
    match = re.search(r"(?:%s)" % "|".join(patterns), text, re.IGNORECASE)
    return match.group(0) if match else None


def _detect_impersonation(text: str) -> tuple[str, list[str]] | None:
    names = sorted(INSTITUTIONS, key=len, reverse=True)
    pattern = r"\b(?:%s)\b" % "|".join(re.escape(name) for name in names)
    match = re.search(pattern, text, re.IGNORECASE)
    if not match:
        return None
    found = match.group(0)
    for name, domains in INSTITUTIONS.items():
        if name.lower() == found.lower():
            return found, domains
    return found, []


def _detect_sender_mismatch(
    impersonated: tuple[str, list[str]] | None, urls: list[str]
) -> str | None:
    if impersonated is None or not urls:
        return None
    name, domains = impersonated
    hosts = [host for url in urls if (host := _host_of(url))]
    if not hosts or not domains:
        return None
    for host in hosts:
        if any(host == domain or host.endswith("." + domain) for domain in domains):
            return None
    return f'Claims to be "{name}" but links to "{hosts[0]}"'


def _trim_evidence(evidence: str) -> str:
    evidence = re.sub(r"\s+", " ", evidence).strip()
    return evidence[:157] + "..." if len(evidence) > 160 else evidence


def analyze(text: str) -> Analysis:
    """Analyze one message and return score, label, signals, explanation."""
    urls = extract_urls(text)
    impersonated = _detect_impersonation(text)

    detected: dict[str, str | None] = {
        "short_url": _detect_suspicious_url(urls),
        "time_pressure": _match_first(text, PATTERNS["time_pressure"]),
        "otp_credential": _match_first(text, PATTERNS["otp_credential"]),
        "impersonation": impersonated[0] if impersonated else None,
        "attachment_download": _match_first(text, PATTERNS["attachment_download"]),
        "sender_mismatch": _detect_sender_mismatch(impersonated, urls),
        "prize_promise": _match_first(text, PATTERNS["prize_promise"]),
        "blocking_threat": _match_first(text, PATTERNS["blocking_threat"]),
    }

    signals = []
    for code, evidence in detected.items():
        if evidence:
            weight, label = SIGNALS[code]
            signals.append(Signal(code, label, weight, _trim_evidence(evidence)))
    signals.sort(key=lambda s: (-s.weight, s.code))

    score = round(min(sum(s.weight for s in signals), MAX_SCORE), 2)
    return Analysis(
        score=score,
        label=label_for_score(score),
        signals=signals,
        explanation=_build_explanation(signals),
    )


def _build_explanation(signals: list[Signal]) -> str:
    if not signals:
        return (
            "No phishing signals were detected in this text. "
            f"Score 0 of 100 from the rule detector ({MODEL_ID})."
        )
    parts = [f'{s.label} ("{s.evidence}")' for s in signals]
    text = f"Detected {len(signals)} signal(s): " + "; ".join(parts) + "."
    codes = {s.code for s in signals}
    if {"otp_credential", "time_pressure"} <= codes and codes & {
        "short_url", "attachment_download"
    }:
        text += (
            " The combination of an OTP request, an external link, and time "
            "pressure is a common phishing pattern."
        )
    elif len(signals) >= 2:
        text += " The combination of signals increases the likelihood of phishing."
    else:
        text += (
            " One signal alone is not enough to conclude phishing; check the "
            "sender context before acting."
        )
    return text

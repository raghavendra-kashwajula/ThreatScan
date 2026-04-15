"""
heuristics.py  —  ThreatScan detection engine (13 checks)
"""
import re
from urllib.parse import urlparse, parse_qs

SHORTENERS = {
    "bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd",
    "buff.ly","adf.ly","tiny.cc","rebrand.ly","cutt.ly","rb.gy",
    "shorturl.at","snip.ly","tr.im","cli.gs","su.pr"
}
SUSPICIOUS_TLDS = {
    ".tk",".ml",".ga",".cf",".gq",".xyz",".top",".work",
    ".click",".download",".loan",".win",".racing",".review",
    ".trade",".date",".accountant",".science",".cricket",".party",
    ".bid",".stream",".faith",".men",".webcam"
}
PHISH_WORDS = [
    "login","signin","verify","secure","account","update","password",
    "bank","paypal","amazon","apple","microsoft","support","alert",
    "confirm","suspended","unlock","billing","invoice","credential",
    "authenticate","recover","security","validate","urgent","warning"
]
MALWARE_EXTS = [
    ".exe",".bat",".cmd",".ps1",".vbs",".jar",".msi",".dll",
    ".scr",".pif",".hta",".wsf",".lnk",".iso",".img",".dmg",".js"
]
BRANDS = [
    "paypal","apple","amazon","microsoft","google","facebook",
    "instagram","netflix","bankofamerica","chase","wellsfargo",
    "dropbox","icloud","linkedin","twitter","whatsapp","telegram"
]
TYPOS = [
    "arnazon","micosoft","gooogle","paylpal","facebok","netfl1x",
    "linkedln","gogle","paypall","amazom","appie","microsooft"
]
MULT = {"low": 0.7, "medium": 1.0, "high": 1.3}


def analyze(url: str, sensitivity: str = "medium") -> dict:
    score = 0
    flags = []
    checks = []
    mult = MULT.get(sensitivity, 1.0)

    # Validate and parse
    raw = url.strip()
    if not raw.startswith(("http://", "https://", "ftp://", "javascript:", "data:")):
        raw = "https://" + raw
    try:
        p = urlparse(raw)
        host = p.hostname.lower() if p.hostname else ""
        path = p.path.lower()
        full = raw.lower()
    except Exception:
        return {"score": 50, "verdict": "SUSPICIOUS", "flags": ["Invalid URL"],
                "checks": [], "parts": {}}

    def add(name, passed, warning, value, detail, weight=0, flag_msg=""):
        nonlocal score
        checks.append({"name": name, "passed": passed, "warning": warning,
                        "value": str(value), "detail": detail})
        if not passed:
            score += round(weight * mult)
            if flag_msg:
                flags.append(flag_msg)

    # ── 1. HTTPS ──
    is_https = p.scheme == "https"
    add("HTTPS Encryption", is_https, False,
        p.scheme, "Encrypted" if is_https else "Unencrypted HTTP", 15,
        "" if is_https else "No HTTPS — unencrypted traffic")

    # ── 2. IP hostname ──
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    add("IP vs Domain", not is_ip, False, host,
        "IP used as hostname" if is_ip else "Valid domain", 30,
        "IP address as hostname" if is_ip else "")

    # ── 3. URL shortener ──
    shortened = host in SHORTENERS or any(host.endswith("." + s) for s in SHORTENERS)
    add("URL Shortener", not shortened, shortened, host,
        "Destination obscured" if shortened else "Direct URL", 20,
        "URL shortener detected" if shortened else "")

    # ── 4. Suspicious TLD ──
    bad_tld = next((t for t in SUSPICIOUS_TLDS if host.endswith(t)), None)
    tld_val = host.rsplit(".", 1)[-1] if "." in host else host
    add("TLD Reputation", not bad_tld, False, tld_val,
        f"High-risk TLD: {bad_tld}" if bad_tld else "Trusted TLD", 20,
        f"Suspicious TLD: {bad_tld}" if bad_tld else "")

    # ── 5. Phishing keywords ──
    kws = [k for k in PHISH_WORDS if k in full]
    kw_weight = min(len(kws) * 7, 25)
    add("Phishing Keywords", len(kws) == 0, len(kws) > 0,
        ", ".join(kws[:3]) if kws else "None",
        f"{len(kws)} keyword(s)" if kws else "None found", kw_weight,
        f"Phishing keyword(s): {', '.join(kws[:2])}" if kws else "")

    # ── 6. Executable extension ──
    exe = next((e for e in MALWARE_EXTS if path.endswith(e) or f"{e}?" in full), None)
    add("Executable File", not exe, False,
        exe or "None", "Malware ext detected" if exe else "No executable", 40,
        f"Executable file linked: {exe}" if exe else "")

    # ── 7. URL length ──
    url_len = len(raw)
    long_url = url_len >= 100
    weight_len = 15 if url_len >= 150 else 8 if long_url else 0
    add("URL Length", not long_url, long_url and url_len < 150,
        f"{url_len} chars",
        "Very long" if url_len >= 150 else "Somewhat long" if long_url else "Normal",
        weight_len, f"Very long URL ({url_len} chars)" if url_len >= 150 else "")

    # ── 8. Subdomain depth ──
    parts = host.split(".")
    depth = max(0, len(parts) - 2)
    add("Subdomain Depth", depth <= 2, depth == 2,
        f"{depth} level(s)", "Deeply nested" if depth > 2 else "Normal depth", 10,
        f"Excessive subdomains ({depth} levels)" if depth > 2 else "")

    # ── 9. Base64 / encoded params ──
    b64 = bool(re.search(r"[?&][^=]+=([A-Za-z0-9+/]{20,}={0,2})", raw))
    add("Encoded Payload", not b64, False, "Detected" if b64 else "None",
        "Base64 params" if b64 else "No obfuscation", 22,
        "Base64 encoded parameters" if b64 else "")

    # ── 10. Brand spoofing ──
    spoof = next(
        (b for b in BRANDS
         if b in host and not host.endswith(f"{b}.com")
         and not host.endswith(f"{b}.org") and not host.endswith(f"{b}.net")),
        None
    )
    add("Brand Spoofing", not spoof, False,
        f"Possible: {spoof}" if spoof else "None",
        "Brand in foreign domain" if spoof else "No spoofing detected", 35,
        f"Brand spoofing: {spoof}" if spoof else "")

    # ── 11. Typosquatting ──
    typo = next((t for t in TYPOS if t in host), None)
    add("Typosquatting", not typo, False,
        f"Detected: {typo}" if typo else "None",
        "Lookalike domain" if typo else "No typosquatting", 35,
        f"Typosquatting: {typo}" if typo else "")

    # ── 12. Chained redirects ──
    redir = len(re.findall(r"https?://", raw))
    add("Chained Redirects", redir <= 1, redir == 2,
        f"{redir} URL(s) in link",
        "Nested URLs" if redir > 1 else "No redirect chain",
        20 if redir > 2 else 10 if redir > 1 else 0,
        "Chained redirect" if redir > 1 else "")

    # ── 13. Dangerous protocol ──
    dangerous = raw.startswith(("javascript:", "data:"))
    add("Protocol Safety", not dangerous, False, p.scheme,
        "Dangerous protocol!" if dangerous else "Safe protocol", 50,
        f"Dangerous protocol: {p.scheme}" if dangerous else "")

    # Final score
    score = min(100, round(score))
    verdict = ("HIGH RISK" if score >= 60
               else "SUSPICIOUS" if score >= 25
               else "LIKELY SAFE")

    parts = {
        "protocol": p.scheme or "—",
        "host":     p.hostname or "—",
        "port":     str(p.port) if p.port else "default",
        "path":     p.path or "/",
        "query":    p.query or "none",
        "fragment": p.fragment or "none",
    }
    return {"score": score, "verdict": verdict,
            "flags": flags, "checks": checks, "parts": parts}

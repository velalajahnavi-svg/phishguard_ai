"""
Canonical URL feature extraction and domain security analysis engine.

IMPORTANT:
- Shared directly by both the offline ML training script (ml/train.py)
  and the live Django backend inference engine to guarantee zero train/serve skew.
- Purely lexical/structural: NEVER fetches or opens submitted URLs.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

# Well-known URL shortener domains
URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "mcaf.ee", "su.pr", "tiny.cc", "lnkd.in", "db.tt",
    "qr.ae", "cur.lv", "ity.im", "q.gs", "po.st", "bc.vc", "twitthis.com",
    "u.to", "j.mp", "buzurl.com", "cutt.ly", "rb.gy", "shorturl.at",
    "t.ly", "v.gd", "x.co", "rebrand.ly", "shorte.st", "clk.sh", "bl.ink",
    "s.id", "tr.im", "chilp.it", "cli.gs", "snipr.com", "prettylinkpro.com",
})

# High-risk or heavily abused TLDs in phishing campaigns
SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "xyz", "club", "work",
    "date", "click", "link", "review", "country", "stream", "download", "win",
    "racing", "party", "loan", "men", "trade", "bid", "accountant", "faith",
    "science", "cricket", "gdn", "mom", "webcam", "support", "rest", "icu",
    "buzz", "cyou", "cfd", "sbs", "quest", "cam", "shop", "online", "site",
    "live", "info", "pro", "cc", "ru", "su",
})

# Multi-part public suffixes to properly split domain vs subdomain without network calls
COMMON_MULTI_TLDS = frozenset({
    "co.uk", "org.uk", "gov.uk", "ac.uk", "co.in", "net.in", "org.in", "gov.in",
    "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn",
    "com.mx", "co.nz", "co.za", "com.sg", "com.hk", "com.tw", "co.kr", "com.tr",
    "com.ar", "com.ua", "co.id", "com.ph", "com.my", "com.pk", "com.eg", "com.ng",
})

SUSPICIOUS_KEYWORDS = frozenset({
    "login", "signin", "sign-in", "log-in", "verify", "verification", "update",
    "secure", "security", "account", "banking", "bank", "confirm", "confirmation",
    "password", "passwd", "credential", "wallet", "suspend", "suspended",
    "unlock", "recover", "recovery", "billing", "invoice", "payment", "pay",
    "alert", "urgent", "expire", "expired", "authenticate", "auth", "webscr",
    "cmd", "submit", "validate", "support", "helpdesk", "refund", "bonus",
    "prize", "winner", "free", "gift", "claim", "crypto", "airdrop", "seed",
    "mnemonic", "kyc", "otp", "token", "session", "oauth", "sso", "portal",
    "service", "notice", "warning", "limited", "locked", "unusual", "activity",
})

SUSPICIOUS_PATH_QUERY_KEYWORDS = frozenset({
    "redirect", "redir", "url=", "next=", "return=", "goto=", "dest=",
    "continue=", "target=", "forward=", "out=", "login", "signin", "verify",
    "update", "password", "token=", "session=", "cmd=", "exec", "shell",
    "wp-admin", "wp-content", "wp-includes", "cgi-bin", ".php?", "base64",
    "credential", "auth", "confirm", "billing", "account", "secure",
})

SUSPICIOUS_EXTENSIONS = frozenset({
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".jar", ".msi", ".apk",
    ".dmg", ".iso", ".hta", ".pif", ".zip", ".rar", ".7z", ".docm", ".xlsm",
})

# Legitimate high-value brands used ONLY for explainable typosquatting / impersonation indicators
PROTECTED_BRANDS: dict[str, tuple[str, ...]] = {
    "google": ("google.com", "google.co.in", "google.co.uk", "youtube.com", "gmail.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "azure.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
    "paypal": ("paypal.com",),
    "meta": ("facebook.com", "instagram.com", "whatsapp.com", "meta.com"),
    "netflix": ("netflix.com",),
    "github": ("github.com", "github.io"),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",),
    "stripe": ("stripe.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "discord": ("discord.com", "discordapp.com"),
    "slack": ("slack.com",),
    "zoom": ("zoom.us",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "usps": ("usps.com",),
    "twitter": ("twitter.com", "x.com"),
    "spotify": ("spotify.com",),
    "shopify": ("shopify.com",),
    "cloudflare": ("cloudflare.com",),
}

# Canonical homoglyph substitution map (single-char lookalikes)
HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "!": "i",
    "¡": "i",
    "а": "a",  # Cyrillic
    "е": "e",  # Cyrillic
    "о": "o",  # Cyrillic
    "р": "p",  # Cyrillic
    "с": "c",  # Cyrillic
    "у": "y",  # Cyrillic
    "х": "x",  # Cyrillic
    "і": "i",  # Cyrillic
})

# Exact ordered list of ML numeric features (used by training & inference)
FEATURE_NAMES: list[str] = [
    "url_length",
    "domain_length",
    "subdomain_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_subdomains",
    "num_hyphens",
    "num_hyphens_domain",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "num_encoded_chars",
    "has_at_symbol",
    "has_double_slash_in_path",
    "has_ip_address",
    "is_shortener",
    "is_https",
    "suspicious_keyword_count",
    "suspicious_path_query_count",
    "has_punycode",
    "has_non_ascii",
    "has_suspicious_tld",
    "domain_entropy",
    "url_entropy",
    "has_non_standard_port",
    "num_query_params",
    "has_brand_impersonation",
    "typosquatting_score",
    "vowel_ratio_domain",
    "max_token_length_domain",
    "hyphen_ratio_domain",
    "has_suspicious_extension",
    "num_path_segments",
    "digits_in_domain",
    "has_prefix_suffix_hyphen",
]

# Bias-mitigated subset used for training on UCI PhiUSIIL.
# Audit showed PhiUSIIL legitimate URLs are 100% HTTPS bare root homepages (0% paths/queries).
# Excluding scheme/path-length/full-URL-count features prevents flagging benign deep links
# (e.g. https://www.google.com/search?q=...) as phishing due to dataset collection bias.
MODEL_FEATURE_NAMES: list[str] = [
    "domain_length",
    "subdomain_length",
    "num_subdomains",
    "num_hyphens_domain",
    "digits_in_domain",
    "has_prefix_suffix_hyphen",
    "domain_entropy",
    "vowel_ratio_domain",
    "max_token_length_domain",
    "hyphen_ratio_domain",
    "has_suspicious_tld",
    "has_ip_address",
    "is_shortener",
    "has_punycode",
    "has_non_ascii",
    "has_at_symbol",
    "has_double_slash_in_path",
    "num_encoded_chars",
    "has_non_standard_port",
    "suspicious_keyword_count",
    "suspicious_path_query_count",
    "has_brand_impersonation",
    "typosquatting_score",
    "has_suspicious_extension",
]

FEATURE_LABELS: dict[str, str] = {
    "url_length": "URL Length",
    "domain_length": "Domain Length",
    "subdomain_length": "Subdomain Length",
    "path_length": "Path Length",
    "query_length": "Query Length",
    "num_dots": "Dot Count",
    "num_subdomains": "Subdomain Count",
    "num_hyphens": "Total Hyphens",
    "num_hyphens_domain": "Domain Hyphens",
    "num_digits": "Digit Count",
    "digit_ratio": "Digit Ratio",
    "num_special_chars": "Special Characters",
    "num_encoded_chars": "URL-Encoded Sequences",
    "has_at_symbol": "Contains '@' Symbol",
    "has_double_slash_in_path": "Redirect '//' in Path",
    "has_ip_address": "IP Address as Host",
    "is_shortener": "URL Shortener Service",
    "is_https": "Uses HTTPS Scheme",
    "suspicious_keyword_count": "Suspicious Keywords",
    "suspicious_path_query_count": "Suspicious Path/Query Terms",
    "has_punycode": "Punycode (xn--) Indicator",
    "has_non_ascii": "Non-ASCII / IDN Characters",
    "has_suspicious_tld": "High-Risk TLD",
    "domain_entropy": "Domain Entropy",
    "url_entropy": "URL Entropy",
    "has_non_standard_port": "Non-Standard Port",
    "num_query_params": "Query Parameter Count",
    "has_brand_impersonation": "Brand Name in Subdomain/Path",
    "typosquatting_score": "Typosquatting Similarity",
    "vowel_ratio_domain": "Domain Vowel Ratio",
    "max_token_length_domain": "Longest Domain Token",
    "hyphen_ratio_domain": "Domain Hyphen Ratio",
    "has_suspicious_extension": "Risky File Extension",
    "num_path_segments": "Path Segment Count",
    "digits_in_domain": "Digits in Domain",
    "has_prefix_suffix_hyphen": "Hyphenated Registrable Domain",
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(text: str) -> str:
    s = text.lower().translate(HOMOGLYPH_MAP)
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return s


def _is_ip_host(hostname: str) -> bool:
    if not hostname:
        return False
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    # Detect decimal / hex / octal IPv4 obfuscation (e.g., 0x7f.0.0.1 or 2130706433)
    if re.fullmatch(r"(0x[0-9a-f]+|0[0-7]+|\d+)", clean, re.IGNORECASE):
        try:
            val = int(clean, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return True
        except ValueError:
            pass
    parts = clean.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-f]+|\d+)", p, re.IGNORECASE) for p in parts):
        return True
    return False


def split_domain(hostname: str) -> tuple[str, str, str]:
    """
    Split a hostname into (subdomain, registrable_domain, suffix) without any network calls.
    Example: 'login.paypal.com.evil.tk' -> ('login.paypal.com', 'evil.tk', 'tk')
    """
    host = hostname.lower().strip().rstrip(".")
    if not host or _is_ip_host(host):
        return "", host, ""
    labels = host.split(".")
    if len(labels) == 1:
        return "", labels[0], ""
    last_two = ".".join(labels[-2:])
    if last_two in COMMON_MULTI_TLDS and len(labels) >= 3:
        suffix = last_two
        reg_domain = ".".join(labels[-3:])
        subdomain = ".".join(labels[:-3])
    else:
        suffix = labels[-1]
        reg_domain = last_two
        subdomain = ".".join(labels[:-2])
    return subdomain, reg_domain, suffix


def detect_typosquatting(
    registrable_domain: str,
    subdomain: str,
    path_and_query: str,
) -> dict[str, Any]:
    """
    Explainable typosquatting and brand impersonation detection.
    Compares the registrable domain label against well-known legitimate domains
    using homoglyph normalization and normalized Levenshtein similarity.
    Returns an indicator dict — NOT proof of phishing.
    """
    result: dict[str, Any] = {
        "score": 0.0,
        "brand_impersonation": False,
        "matches": [],
    }
    if not registrable_domain or _is_ip_host(registrable_domain):
        return result

    dom_label = registrable_domain.split(".")[0].lower()
    dom_norm = _normalize_homoglyphs(dom_label)
    dom_clean = re.sub(r"[^a-z]", "", dom_norm)

    sub_lower = subdomain.lower()
    sub_norm = _normalize_homoglyphs(sub_lower)
    pq_lower = path_and_query.lower()

    best_score = 0.0
    matches: list[dict[str, Any]] = []

    for brand, official_domains in PROTECTED_BRANDS.items():
        # Exact legitimate domain match — no warning
        if registrable_domain.lower() in official_domains:
            return {"score": 0.0, "brand_impersonation": False, "matches": []}

        # 1. Check lookalike / homoglyph / edit distance on registrable domain label
        if len(brand) >= 4 and len(dom_label) >= 3:
            # Direct homoglyph match (e.g., paypa1 -> paypal, g00gle -> google)
            if dom_norm == brand and dom_label != brand:
                sim = 0.98
                matches.append({
                    "brand": brand,
                    "official_domain": official_domains[0],
                    "reason": f"Domain '{registrable_domain}' uses character substitution (homoglyph) resembling '{official_domains[0]}'.",
                    "similarity": round(sim, 3),
                    "type": "homoglyph",
                })
                best_score = max(best_score, sim)
                continue

            dist_raw = _levenshtein(dom_label, brand)
            dist_norm = _levenshtein(dom_norm, brand)
            dist = min(dist_raw, dist_norm)
            max_len = max(len(dom_label), len(brand))
            sim = 1.0 - (dist / max_len) if max_len else 0.0

            # Flag close edit distances (1-2 chars off on brands >= 5 chars, or 1 char on 4-char brands)
            max_dist = 2 if len(brand) >= 6 else 1
            if 0 < dist <= max_dist and sim >= 0.72:
                matches.append({
                    "brand": brand,
                    "official_domain": official_domains[0],
                    "reason": f"Domain '{registrable_domain}' closely resembles '{official_domains[0]}' (edit distance: {dist}, similarity: {int(sim * 100)}%).",
                    "similarity": round(sim, 3),
                    "type": "edit_distance",
                })
                best_score = max(best_score, sim)
                continue

            # Brand embedded with extra words/hyphens in registrable domain (e.g. paypal-secure-login.xyz)
            if brand in dom_clean and dom_label != brand and len(dom_label) <= len(brand) + 20:
                matches.append({
                    "brand": brand,
                    "official_domain": official_domains[0],
                    "reason": f"Domain '{registrable_domain}' embeds brand name '{brand}' while not matching official domain '{official_domains[0]}'.",
                    "similarity": 0.85,
                    "type": "embedded_brand",
                })
                best_score = max(best_score, 0.85)
                result["brand_impersonation"] = True
                continue

        # 2. Brand name in subdomain (e.g., paypal.com.verify-user.tk)
        if len(brand) >= 4 and (
            re.search(rf"(^|[.\-_]){re.escape(brand)}([.\-_]|$)", sub_lower)
            or re.search(rf"(^|[.\-_]){re.escape(brand)}([.\-_]|$)", sub_norm)
        ):
            matches.append({
                "brand": brand,
                "official_domain": official_domains[0],
                "reason": f"Subdomain contains '{brand}', whereas the actual registrable domain is '{registrable_domain}'.",
                "similarity": 0.80,
                "type": "subdomain_impersonation",
            })
            best_score = max(best_score, 0.80)
            result["brand_impersonation"] = True

        # 3. Brand name in path combined with credential-style keyword
        elif len(brand) >= 5 and f"/{brand}" in pq_lower and any(k in pq_lower for k in ("login", "signin", "verify", "account", "secure", "update")):
            matches.append({
                "brand": brand,
                "official_domain": official_domains[0],
                "reason": f"URL path references '{brand}' alongside authentication-related terms on an unrelated domain '{registrable_domain}'.",
                "similarity": 0.65,
                "type": "path_impersonation",
            })
            best_score = max(best_score, 0.65)
            result["brand_impersonation"] = True

    matches.sort(key=lambda m: m["similarity"], reverse=True)
    result["score"] = round(best_score, 4)
    result["matches"] = matches[:5]
    return result


def normalize_url_string(raw_url: str) -> str:
    """Trim whitespace and prepend http:// if no scheme is present."""
    url = raw_url.strip()
    if not url:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", url):
        url = f"http://{url}"
    return url


def extract_url_features(raw_url: str) -> tuple[dict[str, float], dict[str, Any]]:
    """
    Extract both:
    1. `features`: Ordered dict matching FEATURE_NAMES (strictly numeric floats).
    2. `details`: Rich metadata & explainable security indicators for UI / reporting.
    """
    url = normalize_url_string(raw_url)
    parsed = urlparse(url)

    scheme = (parsed.scheme or "").lower()
    netloc = parsed.netloc or ""
    # Handle URLs with credentials userinfo@host
    has_at = "@" in url
    hostname = (parsed.hostname or "").lower()
    port = parsed.port
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    path_and_query = f"{path}?{query}" if query else path

    subdomain, reg_domain, suffix = split_domain(hostname)
    is_ip = _is_ip_host(hostname)
    is_shortener = reg_domain in URL_SHORTENERS or hostname in URL_SHORTENERS
    is_https = scheme == "https"

    url_lower = url.lower()
    decoded_url = unquote(url_lower)

    # Suspicious keyword counts
    found_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in decoded_url})
    found_pq_keywords = sorted({kw for kw in SUSPICIOUS_PATH_QUERY_KEYWORDS if kw in path_and_query.lower()})

    # Character & structural counts
    encoded_matches = re.findall(r"%[0-9a-fA-F]{2}", url)
    special_chars = re.findall(r"[^a-zA-Z0-9.\-/:]", url)
    num_digits = sum(c.isdigit() for c in url)
    digits_in_domain = sum(c.isdigit() for c in hostname)
    num_dots = url.count(".")
    num_subdomains = len([p for p in subdomain.split(".") if p]) if subdomain else 0
    num_hyphens = url.count("-")
    num_hyphens_domain = hostname.count("-")
    has_double_slash_path = "//" in path

    # Punycode / IDN detection
    has_punycode = "xn--" in hostname
    has_non_ascii = any(ord(ch) > 127 for ch in url)

    # Suspicious TLD & file extension
    has_suspicious_tld = (suffix in SUSPICIOUS_TLDS) and not is_ip
    path_lower = path.lower()
    matched_ext = next((ext for ext in SUSPICIOUS_EXTENSIONS if path_lower.endswith(ext)), "")
    has_suspicious_ext = bool(matched_ext)

    # Entropy & lexical stats
    domain_entropy = _shannon_entropy(hostname)
    url_entropy = _shannon_entropy(url)
    vowels = sum(1 for c in hostname if c in "aeiou")
    alpha_count = sum(1 for c in hostname if c.isalpha())
    vowel_ratio_domain = (vowels / alpha_count) if alpha_count > 0 else 0.0
    dom_tokens = [t for t in re.split(r"[.\-_]", hostname) if t]
    max_token_length_domain = max((len(t) for t in dom_tokens), default=0)
    hyphen_ratio_domain = (num_hyphens_domain / len(hostname)) if hostname else 0.0
    reg_label = reg_domain.split(".")[0] if reg_domain else ""
    has_prefix_suffix_hyphen = "-" in reg_label
    has_non_standard_port = port is not None and port not in (80, 443)
    num_query_params = len(parse_qs(query, keep_blank_values=True))
    num_path_segments = len([seg for seg in path.split("/") if seg])

    # Typosquatting & brand impersonation
    typosquat = detect_typosquatting(reg_domain, subdomain, path_and_query)

    features: dict[str, float] = {
        "url_length": float(len(url)),
        "domain_length": float(len(hostname)),
        "subdomain_length": float(len(subdomain)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(num_dots),
        "num_subdomains": float(num_subdomains),
        "num_hyphens": float(num_hyphens),
        "num_hyphens_domain": float(num_hyphens_domain),
        "num_digits": float(num_digits),
        "digit_ratio": round(num_digits / max(len(url), 1), 6),
        "num_special_chars": float(len(special_chars)),
        "num_encoded_chars": float(len(encoded_matches)),
        "has_at_symbol": 1.0 if has_at else 0.0,
        "has_double_slash_in_path": 1.0 if has_double_slash_path else 0.0,
        "has_ip_address": 1.0 if is_ip else 0.0,
        "is_shortener": 1.0 if is_shortener else 0.0,
        "is_https": 1.0 if is_https else 0.0,
        "suspicious_keyword_count": float(len(found_keywords)),
        "suspicious_path_query_count": float(len(found_pq_keywords)),
        "has_punycode": 1.0 if has_punycode else 0.0,
        "has_non_ascii": 1.0 if has_non_ascii else 0.0,
        "has_suspicious_tld": 1.0 if has_suspicious_tld else 0.0,
        "domain_entropy": round(domain_entropy, 6),
        "url_entropy": round(url_entropy, 6),
        "has_non_standard_port": 1.0 if has_non_standard_port else 0.0,
        "num_query_params": float(num_query_params),
        "has_brand_impersonation": 1.0 if typosquat["brand_impersonation"] else 0.0,
        "typosquatting_score": float(typosquat["score"]),
        "vowel_ratio_domain": round(vowel_ratio_domain, 6),
        "max_token_length_domain": float(max_token_length_domain),
        "hyphen_ratio_domain": round(hyphen_ratio_domain, 6),
        "has_suspicious_extension": 1.0 if has_suspicious_ext else 0.0,
        "num_path_segments": float(num_path_segments),
        "digits_in_domain": float(digits_in_domain),
        "has_prefix_suffix_hyphen": 1.0 if has_prefix_suffix_hyphen else 0.0,
    }

    # Generate structured, rule-verified security indicators for display & storage
    indicators: list[dict[str, str]] = []
    if is_ip:
        indicators.append({
            "code": "IP_ADDRESS_HOST",
            "title": "IP Address Used Instead of Domain",
            "severity": "high",
            "description": f"The host '{hostname}' is a raw IP address. Legitimate consumer sites almost always use registered domain names.",
            "category": "domain",
        })
    if has_at:
        indicators.append({
            "code": "AT_SYMBOL_OBFUSCATION",
            "title": "Contains '@' Symbol",
            "severity": "high",
            "description": "An '@' symbol in a URL can cause browsers to ignore text before it and navigate to the host after it.",
            "category": "obfuscation",
        })
    if has_punycode or has_non_ascii:
        indicators.append({
            "code": "PUNYCODE_IDN",
            "title": "Punycode / Internationalized Domain Indicator",
            "severity": "high" if has_punycode else "medium",
            "description": "Internationalized or punycode (xn--) characters can be used in homograph attacks to visually mimic trusted domains.",
            "category": "domain",
        })
    if typosquat["matches"]:
        top_match = typosquat["matches"][0]
        indicators.append({
            "code": "POSSIBLE_TYPOSQUATTING",
            "title": f"Possible Lookalike of '{top_match['brand'].title()}'",
            "severity": "high" if top_match["similarity"] >= 0.85 else "medium",
            "description": f"{top_match['reason']} (Similarity check is an indicator, not definitive proof of phishing.)",
            "category": "typosquatting",
        })
    if is_shortener:
        indicators.append({
            "code": "URL_SHORTENER",
            "title": "URL Shortening Service Detected",
            "severity": "medium",
            "description": f"'{reg_domain}' hides the true destination URL. Attackers often abuse shorteners to conceal phishing links.",
            "category": "structure",
        })
    if not is_https:
        indicators.append({
            "code": "NO_HTTPS",
            "title": "Unencrypted HTTP Connection",
            "severity": "medium",
            "description": "The URL uses HTTP instead of HTTPS. Note: HTTPS encrypts transit but alone does NOT guarantee a website is safe.",
            "category": "transport",
        })
    if num_subdomains >= 3:
        indicators.append({
            "code": "EXCESSIVE_SUBDOMAINS",
            "title": "Multiple Nested Subdomains",
            "severity": "high" if num_subdomains >= 4 else "medium",
            "description": f"Detected {num_subdomains} subdomains under '{reg_domain}'. Phishing URLs often stack subdomains to look legitimate.",
            "category": "structure",
        })
    if has_suspicious_tld:
        indicators.append({
            "code": "SUSPICIOUS_TLD",
            "title": f"Commonly Abused TLD (.{suffix})",
            "severity": "medium",
            "description": f"The top-level domain '.{suffix}' appears frequently in low-cost or disposable phishing registrations.",
            "category": "domain",
        })
    if len(url) >= 75:
        indicators.append({
            "code": "LONG_URL",
            "title": "Unusually Long URL",
            "severity": "high" if len(url) >= 120 else "medium",
            "description": f"The URL is {len(url)} characters long. Long URLs are often used to obscure the true destination host.",
            "category": "structure",
        })
    if len(hostname) >= 35:
        indicators.append({
            "code": "LONG_DOMAIN",
            "title": "Unusually Long Hostname",
            "severity": "medium",
            "description": f"The hostname is {len(hostname)} characters long, which is longer than typical legitimate domains.",
            "category": "domain",
        })
    if num_hyphens_domain >= 2 or has_prefix_suffix_hyphen:
        indicators.append({
            "code": "HYPHENATED_DOMAIN",
            "title": "Suspicious Hyphen Pattern in Domain",
            "severity": "medium" if num_hyphens_domain >= 2 else "low",
            "description": f"Detected {num_hyphens_domain} hyphen(s) in the hostname. Phishing domains frequently combine words with hyphens.",
            "category": "domain",
        })
    if found_keywords:
        indicators.append({
            "code": "SUSPICIOUS_KEYWORDS",
            "title": "Security/Credential Keywords Detected",
            "severity": "high" if len(found_keywords) >= 3 else "medium",
            "description": f"Found phishing-associated keywords: {', '.join(found_keywords[:8])}.",
            "category": "keywords",
        })
    if found_pq_keywords:
        indicators.append({
            "code": "SUSPICIOUS_PATH_QUERY",
            "title": "Suspicious Path or Query Parameters",
            "severity": "medium",
            "description": f"Detected suspicious path/query terms: {', '.join(found_pq_keywords[:6])}.",
            "category": "structure",
        })
    if len(encoded_matches) >= 3:
        indicators.append({
            "code": "EXCESSIVE_ENCODING",
            "title": "Heavy URL Percent-Encoding",
            "severity": "medium",
            "description": f"Found {len(encoded_matches)} percent-encoded sequences, which can be used to mask suspicious keywords or characters.",
            "category": "obfuscation",
        })
    if has_double_slash_path:
        indicators.append({
            "code": "DOUBLE_SLASH_PATH",
            "title": "Double Slash '//' Inside Path",
            "severity": "medium",
            "description": "Contains '//' after the domain, commonly used in open-redirect chains.",
            "category": "obfuscation",
        })
    if has_non_standard_port:
        indicators.append({
            "code": "NON_STANDARD_PORT",
            "title": f"Non-Standard Port ({port})",
            "severity": "medium",
            "description": f"The URL specifies port {port} instead of standard web ports (80/443).",
            "category": "transport",
        })
    if has_suspicious_ext:
        indicators.append({
            "code": "SUSPICIOUS_EXTENSION",
            "title": f"Risky File Extension ({matched_ext})",
            "severity": "high",
            "description": f"The path points to a '{matched_ext}' file, which may deliver executable or macro-enabled payloads.",
            "category": "payload",
        })
    if domain_entropy >= 3.85 and not is_ip:
        indicators.append({
            "code": "HIGH_DOMAIN_ENTROPY",
            "title": "High Domain Randomness (Entropy)",
            "severity": "medium",
            "description": f"Hostname Shannon entropy is {domain_entropy:.2f}, suggesting possibly auto-generated or obfuscated naming.",
            "category": "domain",
        })
    if digits_in_domain >= 4 and not is_ip:
        indicators.append({
            "code": "MANY_DOMAIN_DIGITS",
            "title": "Excessive Digits in Domain",
            "severity": "low",
            "description": f"The hostname contains {digits_in_domain} digits, which is common in disposable domains.",
            "category": "domain",
        })
    if is_https and not any(i["severity"] == "high" for i in indicators):
        indicators.append({
            "code": "HTTPS_PRESENT",
            "title": "HTTPS Enabled (Not a Safety Guarantee)",
            "severity": "info",
            "description": "The URL uses HTTPS encryption. Phishing sites can also use HTTPS certificates, so always evaluate other risk indicators.",
            "category": "transport",
        })

    details: dict[str, Any] = {
        "normalized_url": url,
        "scheme": scheme,
        "hostname": hostname,
        "subdomain": subdomain,
        "registrable_domain": reg_domain,
        "tld": suffix,
        "port": port,
        "path": path,
        "query": query,
        "has_fragment": bool(fragment),
        "found_keywords": found_keywords,
        "found_path_query_keywords": found_pq_keywords,
        "typosquatting": typosquat,
        "is_ip_address": is_ip,
        "is_shortener": is_shortener,
        "is_https": is_https,
        "has_punycode": has_punycode,
        "indicators": indicators,
    }
    return features, details


def features_to_vector(features: dict[str, float], feature_names: list[str] | None = None) -> list[float]:
    """Convert feature dict to ordered list matching given feature_names (defaults to FEATURE_NAMES)."""
    names = feature_names if feature_names is not None else FEATURE_NAMES
    return [float(features.get(name, 0.0)) for name in names]

"""
Input validation, SSRF defense, and safe file upload utilities.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from io import BytesIO
from typing import Tuple
from urllib.parse import urlparse

from PIL import Image, UnidentifiedImageError

from .feature_extractor import normalize_url_string

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = frozenset({"http", "https"})
DANGEROUS_SCHEMES = frozenset({
    "javascript", "data", "vbscript", "file", "ftp", "blob", "about", "chrome",
})

ALLOWED_IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg"})
ALLOWED_IMAGE_FORMATS = frozenset({"PNG", "JPEG"})
MAX_IMAGE_PIXELS = 25_000_000  # Decompression bomb guard
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

# Control characters / CRLF injection guard
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def validate_submitted_url(raw_url: str) -> Tuple[bool, str, str]:
    """
    Validate a user-submitted or QR-extracted URL string.
    Returns (is_valid, normalized_url_or_empty, error_message).
    """
    if not isinstance(raw_url, str):
        return False, "", "URL must be a text string."

    cleaned = raw_url.strip()
    if not cleaned:
        return False, "", "Please enter a URL to analyze."

    if len(cleaned) > MAX_URL_LENGTH:
        return False, "", f"URL exceeds the maximum allowed length of {MAX_URL_LENGTH} characters."

    if CONTROL_CHAR_RE.search(cleaned):
        return False, "", "URL contains invalid control characters."

    # Explicitly reject dangerous non-HTTP schemes
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):", cleaned)
    if scheme_match and scheme_match.group(1).lower() in DANGEROUS_SCHEMES:
        return False, "", f"Scheme '{scheme_match.group(1).lower()}:' is not allowed for safety reasons."

    normalized = normalize_url_string(cleaned)
    parsed = urlparse(normalized)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return False, "", "Only HTTP and HTTPS URLs are supported for analysis."

    hostname = (parsed.hostname or "").strip()
    if not hostname:
        return False, "", "URL must include a valid domain name or IP address."

    if " " in hostname or any(ch in hostname for ch in ("<", ">", '"', "'", "`", "\\")):
        return False, "", "Hostname contains invalid characters."

    # Validate explicit port range if provided
    try:
        _ = parsed.port
    except ValueError:
        return False, "", "URL contains an invalid port number."

    # Require either a dot (domain / IPv4) or valid IPv6 literal or localhost
    is_valid_ip = False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_valid_ip = True
    except ValueError:
        pass

    if not is_valid_ip and "." not in hostname and hostname.lower() != "localhost":
        return False, "", "Please enter a complete URL with a domain extension (e.g., https://example.com)."

    return True, normalized, ""


def is_likely_url(content: str) -> bool:
    """
    Determine whether decoded QR code text represents an HTTP(S) URL or domain link.
    Returns False for plain text, vCards, WiFi payloads, phone numbers, etc.
    """
    if not content or not isinstance(content, str):
        return False
    text = content.strip()
    if not text or "\n" in text or " " in text:
        return False
    lower = text.lower()
    if lower.startswith(("http://", "https://")):
        valid, _, _ = validate_submitted_url(text)
        return valid
    # Bare domain pattern like "example.com/login" or "www.example.com"
    if re.match(r"^(www\.)?[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+([/:?#].*)?$", text):
        # Avoid falsely treating version strings or filenames like "report.pdf" without slash/tld
        tld = text.split("/")[0].split("?")[0].split(".")[-1].lower()
        if tld in {"png", "jpg", "jpeg", "gif", "pdf", "doc", "docx", "txt", "csv", "mp3", "mp4"}:
            return False
        if len(tld) >= 2 and tld.isalpha():
            valid, _, _ = validate_submitted_url(text)
            return valid
    return False


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def assert_safe_ssrf_target(url: str) -> Tuple[bool, str]:
    """
    SSRF protection guard for any server-side URL lookup.
    Blocks localhost, private RFC1918, link-local (including 169.254.169.254),
    loopback, multicast, reserved IPs, and DNS rebinding to internal targets.
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return False, "Blocked unsupported URL scheme."

    hostname = (parsed.hostname or "").strip().lower().strip("[]")
    if not hostname:
        return False, "Missing hostname."

    if hostname in {"localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal"}:
        return False, "Internal hostnames are blocked for security (SSRF protection)."

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(ip_obj):
            return False, f"Internal or reserved IP address ({hostname}) is blocked (SSRF protection)."
        return True, ""
    except ValueError:
        pass

    # DNS resolution check (guards against hostnames pointing at private IPs)
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror:
        # Unresolvable host is not an internal target; external intel APIs may still have history for it
        return True, ""

    for info in infos:
        addr = info[4][0]
        try:
            resolved_ip = ipaddress.ip_address(addr)
            if _is_forbidden_ip(resolved_ip):
                return False, "Hostname resolves to an internal/private IP address (SSRF protection)."
        except ValueError:
            return False, "Hostname resolved to an invalid address."

    return True, ""


def validate_qr_image_upload(uploaded_file, max_size_bytes: int) -> Tuple[bool, str]:
    """
    Strictly validate an uploaded QR code image file:
    - Extension must be .png, .jpg, or .jpeg
    - Size must be > 0 and <= max_size_bytes
    - Content must decode cleanly as PNG or JPEG via Pillow
    """
    if uploaded_file is None:
        return False, "Please upload a QR code image file."

    name = getattr(uploaded_file, "name", "") or ""
    lower_name = name.lower()
    if not any(lower_name.endswith(ext) for ext in ALLOWED_IMAGE_EXTENSIONS):
        return False, "Unsupported file type. Please upload a PNG, JPG, or JPEG image."

    size = getattr(uploaded_file, "size", 0) or 0
    if size <= 0:
        return False, "The uploaded file is empty."
    if size > max_size_bytes:
        max_mb = max_size_bytes / (1024 * 1024)
        return False, f"File size exceeds the maximum allowed limit of {max_mb:.1f} MB."

    try:
        raw_bytes = uploaded_file.read()
        uploaded_file.seek(0)
    except Exception:
        return False, "Could not read the uploaded image file."

    try:
        with Image.open(BytesIO(raw_bytes)) as img:
            if img.format not in ALLOWED_IMAGE_FORMATS:
                return False, "Invalid image content. Only real PNG and JPEG images are accepted."
            width, height = img.size
            if width <= 0 or height <= 0:
                return False, "Image dimensions are invalid."
            if width * height > MAX_IMAGE_PIXELS:
                return False, "Image resolution is too large."
            img.verify()
    except Image.DecompressionBombError:
        return False, "Image exceeds safe decompression limits."
    except (UnidentifiedImageError, OSError):
        return False, "The uploaded file is corrupted or not a valid image."

    return True, ""

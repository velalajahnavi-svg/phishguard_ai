"""
QR code image decoder supporting single and multiple QR codes.
Uses OpenCV (`cv2.QRCodeDetector`) and optionally Pyzbar (`pyzbar.decode`).
Gracefully handles missing native libzbar DLL on Windows while still decoding
single and multi-QR images reliably via OpenCV preprocessing passes.
"""

from __future__ import annotations

import logging
from io import BytesIO
from typing import Any

import cv2
import numpy as np
from PIL import Image, ImageOps

logger = logging.getLogger(__name__)

try:
    from pyzbar.pyzbar import decode as pyzbar_decode  # type: ignore
    PYZBAR_AVAILABLE = True
except Exception:
    PYZBAR_AVAILABLE = False
    pyzbar_decode = None


def _decode_with_opencv(detector: cv2.QRCodeDetector, img: np.ndarray) -> list[str]:
    results: list[str] = []
    # 1. Attempt multi-QR detection first
    try:
        retval, decoded_info, _, _ = detector.detectAndDecodeMulti(img)
        if retval and decoded_info:
            for item in decoded_info:
                if item and item.strip():
                    results.append(item.strip())
    except Exception:
        pass

    # 2. Fallback to single-QR detection if multi missed anything
    if not results:
        try:
            data, _, _ = detector.detectAndDecode(img)
            if data and data.strip():
                results.append(data.strip())
        except Exception:
            pass
    return results


def _decode_with_pyzbar(img: np.ndarray) -> list[str]:
    if not PYZBAR_AVAILABLE or pyzbar_decode is None:
        return []
    results: list[str] = []
    try:
        decoded_objects = pyzbar_decode(img)
        for obj in decoded_objects:
            if obj.type == "QRCODE":
                text = obj.data.decode("utf-8", errors="replace").strip()
                if text:
                    results.append(text)
    except Exception as exc:
        logger.debug("Pyzbar decode error: %s", exc)
    return results


def decode_qr_image(raw_bytes: bytes) -> dict[str, Any]:
    """
    Decode all QR codes present in an uploaded PNG/JPG/JPEG image.
    Returns:
      {
        "payloads": [...unique decoded strings...],
        "decoder_used": "pyzbar+opencv" | "opencv" | "pyzbar",
        "pyzbar_available": bool,
        "image_width": int,
        "image_height": int,
      }
    """
    # Load via Pillow with EXIF orientation applied and white background for RGBA transparency
    with Image.open(BytesIO(raw_bytes)) as pil_img:
        pil_img = ImageOps.exif_transpose(pil_img)
        if pil_img.mode in ("RGBA", "LA", "P"):
            rgba = pil_img.convert("RGBA")
            bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
            pil_rgb = Image.alpha_composite(bg, rgba).convert("RGB")
        else:
            pil_rgb = pil_img.convert("RGB")
        width, height = pil_rgb.size
        bgr = cv2.cvtColor(np.array(pil_rgb), cv2.COLOR_RGB2BGR)

    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    # Build preprocessing variants for challenging/low-contrast/bordered QR images
    variants: list[np.ndarray] = [bgr, gray]
    # Add generous white quiet zone (helps cropped QR screenshots)
    padded = cv2.copyMakeBorder(gray, 32, 32, 32, 32, cv2.BORDER_CONSTANT, value=255)
    variants.append(padded)
    # Adaptive threshold for uneven lighting / photos of screens
    thresh = cv2.adaptiveThreshold(
        padded, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 7
    )
    variants.append(thresh)
    # Upscale small QR images
    if min(width, height) < 300:
        scale = 3
        variants.append(cv2.resize(padded, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC))

    detector = cv2.QRCodeDetector()
    seen: dict[str, None] = {}
    used_engines: set[str] = set()

    for img_var in variants:
        if PYZBAR_AVAILABLE:
            pz_hits = _decode_with_pyzbar(img_var)
            if pz_hits:
                used_engines.add("pyzbar")
                for h in pz_hits:
                    seen[h] = None
        cv_hits = _decode_with_opencv(detector, img_var)
        if cv_hits:
            used_engines.add("opencv")
            for h in cv_hits:
                seen[h] = None
        # Continue across first couple variants so multi-QR images aren't missed
        if len(seen) >= 1 and img_var is gray:
            # If both decoders already ran on grayscale and found QR(s), keep going only if single-pass missed
            break

    decoder_label = "+".join(sorted(used_engines)) if used_engines else (
        "pyzbar+opencv" if PYZBAR_AVAILABLE else "opencv"
    )
    return {
        "payloads": list(seen.keys()),
        "decoder_used": decoder_label,
        "pyzbar_available": PYZBAR_AVAILABLE,
        "image_width": width,
        "image_height": height,
    }


def get_qr_engine_status() -> dict[str, Any]:
    return {
        "opencv_available": True,
        "pyzbar_available": PYZBAR_AVAILABLE,
        "multi_qr_supported": True,
    }

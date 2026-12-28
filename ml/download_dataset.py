"""
Download the official UCI PhiUSIIL Phishing URL Dataset (CC BY 4.0).

Source:
  https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
Authors:
  A. Prasad and S. Chandra (2024)
License:
  Creative Commons Attribution 4.0 International (CC BY 4.0)
Size:
  235,795 URLs (134,850 legitimate, 100,945 phishing)

Note: PhishGuard AI uses ONLY the URL strings and ground-truth labels
from this dataset. Webpage HTML features are intentionally dropped so
the trained model never needs to fetch or open submitted URLs.
"""

from __future__ import annotations

import os
import sys
import zipfile
from pathlib import Path

import requests

UCI_ZIP_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
RAW_DIR = Path(__file__).resolve().parent / "data" / "raw"
TARGET_CSV = RAW_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"


def download_phiusiil(force: bool = False) -> Path:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    if TARGET_CSV.exists() and not force:
        print(f"[INFO] Dataset already exists at: {TARGET_CSV}")
        return TARGET_CSV

    zip_path = RAW_DIR / "phiusiil.zip"
    print(f"[INFO] Downloading UCI PhiUSIIL dataset from {UCI_ZIP_URL} ...")
    try:
        with requests.get(UCI_ZIP_URL, stream=True, timeout=60) as resp:
            resp.raise_for_status()
            total = int(resp.headers.get("content-length", 0))
            downloaded = 0
            with open(zip_path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=1024 * 64):
                    if chunk:
                        f.write(chunk)
                        downloaded += len(chunk)
                        if total:
                            pct = (downloaded / total) * 100
                            print(f"\r  Downloaded {downloaded / (1024 * 1024):.1f} MB ({pct:.1f}%)", end="", flush=True)
            print()
    except Exception as exc:
        print(f"\n[ERROR] Failed to download dataset: {exc}", file=sys.stderr)
        print(
            "\nManual download instructions:\n"
            "  1. Visit https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset\n"
            "  2. Download and extract PhiUSIIL_Phishing_URL_Dataset.csv\n"
            f"  3. Place it at: {TARGET_CSV}\n"
            "  4. Run: python ml/train.py",
            file=sys.stderr,
        )
        raise

    print("[INFO] Extracting CSV ...")
    with zipfile.ZipFile(zip_path, "r") as zf:
        csv_members = [m for m in zf.namelist() if m.lower().endswith(".csv")]
        if not csv_members:
            raise RuntimeError("No CSV file found inside downloaded archive.")
        member = csv_members[0]
        with zf.open(member) as src, open(TARGET_CSV, "wb") as dst:
            dst.write(src.read())

    # Remove zip archive to save disk space
    try:
        os.remove(zip_path)
    except OSError:
        pass

    print(f"[OK] Saved dataset to: {TARGET_CSV} ({TARGET_CSV.stat().st_size / (1024 * 1024):.1f} MB)")
    return TARGET_CSV


if __name__ == "__main__":
    download_phiusiil(force="--force" in sys.argv)

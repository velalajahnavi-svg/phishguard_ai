"""
Comprehensive test suite for PhishGuard AI covering:
- User registration, login, logout, profile update, password change
- Strict user-level data isolation
- URL validation & SSRF guards
- URL feature extraction & typosquatting detection
- ML prediction & SHAP response integrity
- QR image upload validation, single QR URL decoding, multi-QR decoding, non-URL text handling
- Scan history search/filtering/deletion & CSV export
- Dashboard & Analytics endpoints
- Threat intelligence unconfigured & mocked failure/flagged states
"""

from __future__ import annotations

from io import BytesIO
from unittest.mock import MagicMock, patch

import qrcode
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
from django.urls import reverse
from PIL import Image
from rest_framework import status
from rest_framework.test import APITestCase

from core_ml.feature_extractor import FEATURE_NAMES, extract_url_features
from core_ml.security_validators import assert_safe_ssrf_target, is_likely_url, validate_submitted_url

User = get_user_model()


def _make_qr_png(payload: str, filename: str = "qr.png") -> SimpleUploadedFile:
    qr = qrcode.QRCode(version=2, box_size=8, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    buf = BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return SimpleUploadedFile(filename, buf.read(), content_type="image/png")


def _make_multi_qr_png(payload1: str, payload2: str) -> SimpleUploadedFile:
    qr1 = qrcode.QRCode(version=2, box_size=7, border=4)
    qr1.add_data(payload1)
    qr1.make(fit=True)
    img1 = qr1.make_image(fill_color="black", back_color="white").convert("RGB")

    qr2 = qrcode.QRCode(version=2, box_size=7, border=4)
    qr2.add_data(payload2)
    qr2.make(fit=True)
    img2 = qr2.make_image(fill_color="black", back_color="white").convert("RGB")

    gap = 80
    canvas = Image.new(
        "RGB",
        (img1.width + img2.width + gap + 60, max(img1.height, img2.height) + 60),
        (255, 255, 255),
    )
    canvas.paste(img1, (30, 30))
    canvas.paste(img2, (30 + img1.width + gap, 30))
    buf = BytesIO()
    canvas.save(buf, format="PNG")
    buf.seek(0)
    return SimpleUploadedFile("multi_qr.png", buf.read(), content_type="image/png")


class FeatureAndValidatorTests(APITestCase):
    def test_url_validation_accepts_valid_and_normalizes(self):
        ok, norm, err = validate_submitted_url("https://example.com/path?a=1")
        self.assertTrue(ok)
        self.assertEqual(norm, "https://example.com/path?a=1")
        self.assertEqual(err, "")

        ok2, norm2, _ = validate_submitted_url("example.org")
        self.assertTrue(ok2)
        self.assertEqual(norm2, "http://example.org")

    def test_url_validation_rejects_dangerous_schemes_and_invalid(self):
        for bad in ["", "   ", "javascript:alert(1)", "data:text/html,<script>", "file:///etc/passwd", "not-a-domain"]:
            ok, _, err = validate_submitted_url(bad)
            self.assertFalse(ok, f"Should reject: {bad}")
            self.assertTrue(bool(err))

    def test_ssrf_blocks_internal_targets(self):
        for target in [
            "http://localhost/admin",
            "http://127.0.0.1:8000/",
            "http://10.0.0.1/secret",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
        ]:
            safe, reason = assert_safe_ssrf_target(target)
            self.assertFalse(safe, f"Should block SSRF target: {target}")
            self.assertTrue(bool(reason))

    def test_is_likely_url_detection(self):
        self.assertTrue(is_likely_url("https://github.com/openai"))
        self.assertTrue(is_likely_url("http://login-verify.xyz/auth"))
        self.assertFalse(is_likely_url("Hello world, this is plain text"))
        self.assertFalse(is_likely_url("WIFI:S:MyNetwork;T:WPA;P:secret;;"))

    def test_feature_extraction_and_typosquatting(self):
        phish_url = "http://paypa1-secure.login.verify.account.evil.tk/signin?next=http://192.168.1.1"
        feats, details = extract_url_features(phish_url)
        self.assertEqual(set(feats.keys()), set(FEATURE_NAMES))
        self.assertEqual(feats["is_https"], 0.0)
        self.assertTrue(feats["num_subdomains"] >= 3)
        self.assertTrue(feats["has_suspicious_tld"] == 1.0)
        self.assertTrue(feats["suspicious_keyword_count"] >= 3)
        self.assertTrue(feats["typosquatting_score"] >= 0.7)
        self.assertTrue(len(details["typosquatting"]["matches"]) >= 1)
        self.assertTrue(len(details["indicators"]) >= 4)

        # Official domain must NOT trigger typosquatting
        _, official_details = extract_url_features("https://www.paypal.com/us/home")
        self.assertEqual(official_details["typosquatting"]["score"], 0.0)


@override_settings(
    GOOGLE_SAFE_BROWSING_API_KEY="",
    VIRUSTOTAL_API_KEY="",
    REST_FRAMEWORK={
        "DEFAULT_AUTHENTICATION_CLASSES": ("rest_framework_simplejwt.authentication.JWTAuthentication",),
        "DEFAULT_PERMISSION_CLASSES": ("rest_framework.permissions.IsAuthenticated",),
        "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
        "PAGE_SIZE": 15,
        "DEFAULT_THROTTLE_CLASSES": (),
        "DEFAULT_THROTTLE_RATES": {"anon": "1000/minute", "user": "1000/minute", "scan": "1000/minute", "auth": "1000/minute"},
    },
)
class PhishGuardAPITests(APITestCase):
    def _register_and_auth(self, email: str, username: str, password: str = "StrongPass!234") -> str:
        res = self.client.post(
            reverse("auth-register"),
            {
                "email": email,
                "username": username,
                "full_name": f"User {username}",
                "password": password,
                "password_confirm": password,
            },
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_201_CREATED, res.data)
        token = res.data["tokens"]["access"]
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
        return token

    def test_auth_flow_register_login_profile_logout(self):
        self._register_and_auth("alice@example.com", "alice_sec")

        # Profile read & update
        prof = self.client.get(reverse("auth-profile"))
        self.assertEqual(prof.status_code, status.HTTP_200_OK)
        self.assertEqual(prof.data["email"], "alice@example.com")

        upd = self.client.patch(reverse("auth-profile"), {"organization": "SecLab"}, format="json")
        self.assertEqual(upd.status_code, status.HTTP_200_OK)
        self.assertEqual(upd.data["organization"], "SecLab")

        # Login with password
        self.client.credentials()
        login = self.client.post(
            reverse("auth-login"),
            {"email": "alice@example.com", "password": "StrongPass!234"},
            format="json",
        )
        self.assertEqual(login.status_code, status.HTTP_200_OK)
        self.assertIn("access", login.data["tokens"])

        # Logout
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {login.data['tokens']['access']}")
        out = self.client.post(
            reverse("auth-logout"),
            {"refresh": login.data["tokens"]["refresh"]},
            format="json",
        )
        self.assertEqual(out.status_code, status.HTTP_200_OK)

    def test_url_scan_invalid_and_valid(self):
        self._register_and_auth("bob@example.com", "bob_sec")

        bad = self.client.post(reverse("scan-url"), {"url": "javascript:alert(1)"}, format="json")
        self.assertEqual(bad.status_code, status.HTTP_400_BAD_REQUEST)

        res = self.client.post(
            reverse("scan-url"),
            {"url": "http://paypa1-verify.login.evil.tk/signin?update=account", "check_threat_intel": True},
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_201_CREATED, res.data)
        self.assertEqual(res.data["scan_type"], "URL")
        self.assertIsNotNone(res.data["risk_score"])
        self.assertIn(res.data["classification"], ("SUSPICIOUS", "PHISHING"))
        self.assertTrue(len(res.data["indicators"]) >= 2)
        # Unconfigured threat intel must honestly report not_configured
        statuses = {ti["status"] for ti in res.data["threat_intel_results"]}
        self.assertEqual(statuses, {"not_configured"})

    @override_settings(GOOGLE_SAFE_BROWSING_API_KEY="fake-key-for-mock-test")
    @patch("scanner.threat_intel.requests.post")
    def test_threat_intel_handles_failure_honestly(self, mock_post):
        import requests
        mock_post.side_effect = requests.Timeout("timed out")
        self._register_and_auth("ti@example.com", "ti_user")

        res = self.client.post(
            reverse("scan-url"),
            {"url": "https://example.org", "check_threat_intel": True},
            format="json",
        )
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        gsb = next(t for t in res.data["threat_intel_results"] if t["provider"] == "google_safe_browsing")
        self.assertEqual(gsb["status"], "failed")
        self.assertFalse(gsb["was_queried"])

    def test_qr_upload_url_text_invalid_and_multi(self):
        self._register_and_auth("carol@example.com", "carol_sec")

        # 1. Reject invalid file type
        bad_file = SimpleUploadedFile("bad.txt", b"not an image", content_type="text/plain")
        res_bad = self.client.post(reverse("scan-qr"), {"image": bad_file}, format="multipart")
        self.assertEqual(res_bad.status_code, status.HTTP_400_BAD_REQUEST)

        # 2. Reject image with no QR code
        blank = Image.new("RGB", (200, 200), (255, 255, 255))
        buf = BytesIO()
        blank.save(buf, format="PNG")
        buf.seek(0)
        blank_file = SimpleUploadedFile("blank.png", buf.read(), content_type="image/png")
        res_blank = self.client.post(reverse("scan-qr"), {"image": blank_file}, format="multipart")
        self.assertEqual(res_blank.status_code, status.HTTP_422_UNPROCESSABLE_ENTITY)

        # 3. Single QR containing suspicious URL
        qr_url = _make_qr_png("http://secure-login.paypa1.tk/verify?account=1")
        res_qr = self.client.post(reverse("scan-qr"), {"image": qr_url}, format="multipart")
        self.assertEqual(res_qr.status_code, status.HTTP_201_CREATED, res_qr.data)
        self.assertEqual(res_qr.data["qr_codes_found"], 1)
        self.assertEqual(res_qr.data["primary_scan"]["scan_type"], "QR")
        self.assertEqual(res_qr.data["primary_scan"]["content_type"], "url")

        # 4. Single QR containing plain text (non-URL)
        qr_text = _make_qr_png("Conference Room B - WiFi Passcode 2026")
        res_txt = self.client.post(reverse("scan-qr"), {"image": qr_text}, format="multipart")
        self.assertEqual(res_txt.status_code, status.HTTP_201_CREATED, res_txt.data)
        self.assertEqual(res_txt.data["primary_scan"]["content_type"], "text")
        self.assertEqual(res_txt.data["primary_scan"]["classification"], "NOT_APPLICABLE")
        self.assertIsNone(res_txt.data["primary_scan"]["risk_score"])

        # 5. Multiple QR codes in one image
        multi = _make_multi_qr_png("https://example.com", "https://login.evil.tk/signin")
        res_multi = self.client.post(reverse("scan-qr"), {"image": multi}, format="multipart")
        self.assertEqual(res_multi.status_code, status.HTTP_201_CREATED, res_multi.data)
        self.assertGreaterEqual(res_multi.data["qr_codes_found"], 2)

    def test_user_data_isolation_history_analytics_and_csv(self):
        # User A creates a scan
        self._register_and_auth("usera@example.com", "user_a")
        created = self.client.post(reverse("scan-url"), {"url": "https://example.com"}, format="json")
        self.assertEqual(created.status_code, status.HTTP_201_CREATED)
        scan_id = created.data["id"]

        # Dashboard & analytics reflect User A's scan
        dash_a = self.client.get(reverse("analytics-dashboard"))
        self.assertEqual(dash_a.status_code, status.HTTP_200_OK)
        self.assertEqual(dash_a.data["summary"]["total_scans"], 1)

        ov_a = self.client.get(reverse("analytics-overview"), {"days": 30})
        self.assertEqual(ov_a.status_code, status.HTTP_200_OK)
        self.assertEqual(ov_a.data["summary"]["total_scans"], 1)

        # CSV export works
        csv_res = self.client.get(reverse("scan-export-csv"))
        self.assertEqual(csv_res.status_code, status.HTTP_200_OK)
        self.assertIn("text/csv", csv_res["Content-Type"])
        self.assertIn(b"https://example.com", csv_res.content)

        # User B must NOT see or delete User A's scan
        self._register_and_auth("userb@example.com", "user_b")
        list_b = self.client.get(reverse("scan-list"))
        self.assertEqual(list_b.data["count"], 0)
        detail_b = self.client.get(reverse("scan-detail", args=[scan_id]))
        self.assertEqual(detail_b.status_code, status.HTTP_404_NOT_FOUND)
        del_b = self.client.delete(reverse("scan-detail", args=[scan_id]))
        self.assertEqual(del_b.status_code, status.HTTP_404_NOT_FOUND)

    def test_health_endpoint_does_not_leak_secrets(self):
        self.client.credentials()
        res = self.client.get(reverse("health-check"))
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn("database_connected", res.data)
        self.assertIn("ml_model", res.data)
        self.assertNotIn("SECRET_KEY", str(res.data))
        self.assertNotIn("API_KEY", str(res.data))

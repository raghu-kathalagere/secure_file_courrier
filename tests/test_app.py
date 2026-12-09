import io
import os
import re
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

os.environ.setdefault("SECRET_KEY", "unit-test-secret-key-0123456789abcdef")
os.environ.setdefault("KEY_ENCRYPTION_KEY", "0123456789abcdef" * 4)

from app import create_app
from app.extensions import db
from app.models import File, FileEvent, User
from app.security_utils import clear_rate_limits
from app.storage_utils import load_encrypted_file


def extract_csrf_token(html_bytes: bytes) -> str:
    html = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    if match:
        return match.group(1)
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    if match:
        return match.group(1)
    raise AssertionError("CSRF token not found in HTML response")


class SecureFileCourierTestCase(unittest.TestCase):
    def setUp(self):
        clear_rate_limits()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.app = create_app(
            config_overrides={
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.tmpdir.name}/test.db",
                "UPLOAD_FOLDER": os.path.join(self.tmpdir.name, "uploads"),
                "AUTH_RATE_LIMIT": (50, 60),
                "API_RATE_LIMIT": (100, 60),
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        self.tmpdir.cleanup()

    def _register_and_login(self, client, email: str, team: str, password: str = "StrongPass123!"):
        reg_page = client.get("/register")
        csrf = extract_csrf_token(reg_page.data)
        res = client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "email": email,
                "team_name": team,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)

        login_page = client.get("/login")
        csrf = extract_csrf_token(login_page.data)
        res = client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "email": email,
                "password": password,
            },
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        return client

    def test_security_headers_and_csrf_enforced(self):
        res = self.client.get("/login")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", res.headers.get("Content-Security-Policy", ""))
        self.assertIn("no-store", res.headers.get("Cache-Control", ""))

        # Missing CSRF token must fail
        bad_post = self.client.post(
            "/register",
            data={
                "email": "nocsrf@example.com",
                "team_name": "Red",
                "password": "StrongPass123!",
                "confirm_password": "StrongPass123!",
            },
        )
        self.assertEqual(bad_post.status_code, 400)

    def test_private_key_encrypted_at_rest_and_open_redirect_blocked(self):
        self._register_and_login(self.client, "alice@example.com", "RedTeam")
        with self.app.app_context():
            alice = User.query.filter_by(email="alice@example.com").first()
            self.assertIsNotNone(alice)
            self.assertTrue(alice.private_key.startswith("enc:v1:"))
            self.assertNotIn("BEGIN RSA PRIVATE KEY", alice.private_key)

        # Logout via POST with CSRF
        dash = self.client.get("/")
        csrf = extract_csrf_token(dash.data)
        self.client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)

        # Attempt open redirect on login
        login_page = self.client.get("/login?next=https://evil.example.com/steal")
        csrf = extract_csrf_token(login_page.data)
        res = self.client.post(
            "/login?next=https://evil.example.com/steal",
            data={"csrf_token": csrf, "email": "alice@example.com", "password": "StrongPass123!"},
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers["Location"].endswith("/"))

    def test_upload_validation_and_zip_traversal_blocked(self):
        self._register_and_login(self.client, "alice@example.com", "RedTeam")
        upload_page = self.client.get("/upload")
        csrf = extract_csrf_token(upload_page.data)

        # Disallowed executable extension
        res_exe = self.client.post(
            "/upload",
            data={"csrf_token": csrf, "file": (io.BytesIO(b"MZ1234"), "malware.exe")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Unsupported file type", res_exe.data)

        # Spoofed PNG magic bytes
        res_fake_png = self.client.post(
            "/upload",
            data={"csrf_token": csrf, "file": (io.BytesIO(b"not a real png"), "fake.png")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"does not match PNG signature", res_fake_png.data)

        # ZIP with path traversal entry
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("../escape.txt", "bad")
        zip_buf.seek(0)
        res_zip = self.client.post(
            "/upload",
            data={"csrf_token": csrf, "file": (zip_buf, "bad.zip")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"unsafe path traversal", res_zip.data)

    def test_storage_path_boundary_check(self):
        with self.app.app_context():
            with self.assertRaises(ValueError):
                load_encrypted_file("/etc/passwd")

    def test_encrypt_share_unshare_key_rotation_and_tamper_detection(self):
        owner_client = self.app.test_client()
        peer_client = self.app.test_client()
        outsider_client = self.app.test_client()

        self._register_and_login(owner_client, "owner@example.com", "Alpha")
        self._register_and_login(peer_client, "peer@example.com", "Alpha")
        self._register_and_login(outsider_client, "outsider@example.com", "Beta")

        with self.app.app_context():
            peer_id = User.query.filter_by(email="peer@example.com").first().id
            outsider_id = User.query.filter_by(email="outsider@example.com").first().id

        # Upload with max_downloads=3 and no initial recipients
        csrf = extract_csrf_token(owner_client.get("/upload").data)
        res_up = owner_client.post(
            "/upload",
            data={
                "csrf_token": csrf,
                "file": (io.BytesIO(b"top secret courier message"), "secret.txt"),
                "max_downloads": "3",
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(res_up.status_code, 200)

        with self.app.app_context():
            file_obj = File.query.filter_by(filename="secret.txt").first()
            fid = file_obj.id
            stored_path = file_obj.stored_path

        # Cross-team sharing blocked
        csrf = extract_csrf_token(owner_client.get(f"/files/{fid}").data)
        bad_share = owner_client.post(
            f"/files/{fid}/share",
            data={"csrf_token": csrf, "recipient_id": str(outsider_id)},
            follow_redirects=True,
        )
        self.assertIn(b"valid teammate", bad_share.data)
        self.assertEqual(outsider_client.get(f"/files/{fid}/download").status_code, 403)

        # Same-team share succeeds
        good_share = owner_client.post(
            f"/files/{fid}/share",
            data={"csrf_token": csrf, "recipient_id": str(peer_id)},
            follow_redirects=True,
        )
        self.assertIn(b"Access granted to peer@example.com", good_share.data)

        dl_peer = peer_client.get(f"/files/{fid}/download")
        self.assertEqual(dl_peer.status_code, 200)
        self.assertEqual(dl_peer.data, b"top secret courier message")

        # Unshare rotates stored blob & AES key and revokes peer access
        csrf = extract_csrf_token(owner_client.get(f"/files/{fid}").data)
        unshare_res = owner_client.post(
            f"/files/{fid}/unshare/{peer_id}",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertIn(b"encryption key rotated", unshare_res.data)
        self.assertFalse(os.path.exists(stored_path))
        self.assertEqual(peer_client.get(f"/files/{fid}/download").status_code, 403)

        # Owner can still download after rotation
        dl_owner = owner_client.get(f"/files/{fid}/download")
        self.assertEqual(dl_owner.status_code, 200)
        self.assertEqual(dl_owner.data, b"top secret courier message")

        # Tampering encrypted blob on disk fails closed
        with self.app.app_context():
            new_path = db.session.get(File, fid).stored_path
        with open(new_path, "r+b") as f:
            raw = bytearray(f.read())
            raw[-1] ^= 0xFF
            f.seek(0)
            f.write(raw)

        tamper_dl = owner_client.get(f"/files/{fid}/download", follow_redirects=True)
        self.assertIn(b"Failed to decrypt file", tamper_dl.data)

    def test_expiry_and_revoke(self):
        self._register_and_login(self.client, "owner@example.com", "Alpha")
        csrf = extract_csrf_token(self.client.get("/upload").data)
        self.client.post(
            "/upload",
            data={
                "csrf_token": csrf,
                "file": (io.BytesIO(b"expiring payload"), "temp.txt"),
                "expires_in_hours": "1",
            },
            content_type="multipart/form-data",
        )
        with self.app.app_context():
            f = File.query.filter_by(filename="temp.txt").first()
            fid = f.id
            f.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.session.commit()

        res_exp = self.client.get(f"/files/{fid}/download", follow_redirects=True)
        self.assertIn(b"share has expired", res_exp.data)

        # Revoke wipes disk file & logs REVOKE
        csrf = extract_csrf_token(self.client.get(f"/files/{fid}").data)
        res_rev = self.client.post(f"/files/{fid}/revoke", data={"csrf_token": csrf}, follow_redirects=True)
        self.assertIn(b"revoked", res_rev.data)
        with self.app.app_context():
            f = db.session.get(File, fid)
            self.assertTrue(f.revoked)
            self.assertEqual(f.stored_path, "")
            events = [e.action for e in FileEvent.query.filter_by(file_id=fid).all()]
            self.assertIn("REVOKE", events)

    def test_dashboard_search_account_password_change_and_api(self):
        self._register_and_login(self.client, "sam@example.com", "Ops")
        csrf = extract_csrf_token(self.client.get("/upload").data)
        self.client.post(
            "/upload",
            data={"csrf_token": csrf, "file": (io.BytesIO(b"report data"), "report.txt")},
            content_type="multipart/form-data",
        )

        # Search filter
        res_search = self.client.get("/?q=report&status=active")
        self.assertIn(b"report.txt", res_search.data)
        res_none = self.client.get("/?q=missing&status=active")
        self.assertNotIn(b"report.txt", res_none.data)

        # Account & password change
        acc = self.client.get("/account")
        self.assertEqual(acc.status_code, 200)
        self.assertIn(b"RSA-2048 Public Key Fingerprint", acc.data)
        csrf = extract_csrf_token(acc.data)
        cp = self.client.post(
            "/account",
            data={
                "csrf_token": csrf,
                "current_password": "StrongPass123!",
                "new_password": "UpdatedPass456!",
                "confirm_new_password": "UpdatedPass456!",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Password updated", cp.data)

        # API login with CSRF token
        api_csrf = self.client.get("/api/csrf-token").get_json()["csrf_token"]
        api_login = self.client.post(
            "/api/login",
            json={"email": "sam@example.com", "password": "UpdatedPass456!"},
            headers={"X-CSRFToken": api_csrf},
        )
        self.assertEqual(api_login.status_code, 200)
        api_files = self.client.get("/api/files").get_json()
        self.assertEqual(len(api_files["owned"]), 1)

    def test_auth_rate_limiting(self):
        self.app.config["AUTH_RATE_LIMIT"] = (3, 60)
        for _ in range(3):
            res = self.client.get("/login")
            self.assertEqual(res.status_code, 200)
        res_limited = self.client.get("/login")
        self.assertEqual(res_limited.status_code, 429)


if __name__ == "__main__":
    unittest.main()

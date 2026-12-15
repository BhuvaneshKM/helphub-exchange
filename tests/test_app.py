"""End-to-end tests for HelpHub Flask application."""

from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path

# Configure isolated SQLite test mode before importing app
TMP_DB = Path(tempfile.gettempdir()) / "helphub_test_suite.db"
os.environ["HELPHUB_DB_MODE"] = "sqlite"
os.environ["HELPHUB_SQLITE_PATH"] = str(TMP_DB)

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402
from db import get_db_connection, init_db  # noqa: E402


class HelpHubTestCase(unittest.TestCase):
    def setUp(self) -> None:
        if TMP_DB.exists():
            TMP_DB.unlink()
        init_db()
        self.app = create_app({"TESTING": True, "SKIP_DB_INIT": True})
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        if TMP_DB.exists():
            TMP_DB.unlink()

    def _extract_csrf(self, html: bytes) -> str:
        text = html.decode("utf-8")
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
        self.assertIsNotNone(match, "CSRF token should be present in rendered form")
        return match.group(1)  # type: ignore[union-attr]

    def _register(self, name: str, email: str, password: str = "Secret123", location: str = "Maple St") -> None:
        page = self.client.get("/register")
        token = self._extract_csrf(page.data)
        resp = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": name,
                "email": email,
                "location": location,
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Welcome", resp.data)

    def _login(self, email: str, password: str = "Secret123") -> None:
        page = self.client.get("/login")
        token = self._extract_csrf(page.data)
        resp = self.client.post(
            "/login",
            data={"csrf_token": token, "email": email, "password": password},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

    def _logout(self) -> None:
        page = self.client.get("/dashboard")
        token = self._extract_csrf(page.data)
        self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)

    def test_public_pages_render(self) -> None:
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn(b"Helping Hands.", home.data)
        self.assertIn(b"Stronger Communities.", home.data)
        self.assertIn(b"Get Started", home.data)
        self.assertIn(b"Volunteer Now", home.data)
        self.assertIn(b"Browse Requests", home.data)
        self.assertIn(b"HelpHub 2027", home.data)

        about = self.client.get("/about")
        self.assertEqual(about.status_code, 200)
        self.assertIn(b"Our Purpose", about.data)
        self.assertIn(b"Our Vision", about.data)
        self.assertIn(b"Our Mission", about.data)

        self.assertEqual(self.client.get("/privacy").status_code, 200)
        self.assertEqual(self.client.get("/terms").status_code, 200)
        self.assertEqual(self.client.get("/nonexistent-route").status_code, 404)

    def test_contact_form_persists_message(self) -> None:
        page = self.client.get("/contact")
        token = self._extract_csrf(page.data)
        resp = self.client.post(
            "/contact",
            data={
                "csrf_token": token,
                "name": "Jordan Lee",
                "email": "jordan@example.com",
                "message": "Love this neighbourhood platform!",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Message Sent!", resp.data)

        db = get_db_connection()
        try:
            row = db.fetchone("SELECT * FROM ContactMessages WHERE email = %s", ("jordan@example.com",))
            self.assertIsNotNone(row)
            self.assertEqual(row["name"], "Jordan Lee")
        finally:
            db.close()

    def test_auth_csrf_and_protected_routes(self) -> None:
        # Protected route redirects when unauthenticated
        dash = self.client.get("/dashboard")
        self.assertEqual(dash.status_code, 302)

        # POST without CSRF returns 403
        bad_post = self.client.post("/login", data={"email": "a@b.com", "password": "123"})
        self.assertEqual(bad_post.status_code, 403)

        self._register("Alice Walker", "alice@example.com")
        db = get_db_connection()
        try:
            user = db.fetchone("SELECT password_hash FROM Users WHERE email = %s", ("alice@example.com",))
            self.assertIsNotNone(user)
            self.assertNotEqual(user["password_hash"], "Secret123")
        finally:
            db.close()

    def test_full_request_and_volunteer_lifecycle(self) -> None:
        # User 1 creates a help request
        self._register("Requester Maya", "maya@example.com", location="Cedar Lane")
        create_page = self.client.get("/requests/new")
        token = self._extract_csrf(create_page.data)
        resp = self.client.post(
            "/requests/new",
            data={
                "csrf_token": token,
                "title": "Pick up fever medication",
                "category": "Medicine",
                "location": "Cedar Lane",
                "description": "Need OTC fever relief from Apollo Pharmacy.",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Pick up fever medication", resp.data)
        self.assertIn("🟡 Pending".encode("utf-8"), resp.data)

        db = get_db_connection()
        try:
            req_id = db.fetchone("SELECT id FROM HelpRequests WHERE title = %s", ("Pick up fever medication",))["id"]
        finally:
            db.close()

        # Edit request
        edit_page = self.client.get(f"/requests/{req_id}/edit")
        token = self._extract_csrf(edit_page.data)
        edit_resp = self.client.post(
            f"/requests/{req_id}/edit",
            data={
                "csrf_token": token,
                "title": "Pick up urgent fever medication",
                "category": "Medicine",
                "location": "Cedar Lane",
                "status": "Pending",
                "description": "Updated pharmacy details.",
            },
            follow_redirects=True,
        )
        self.assertEqual(edit_resp.status_code, 200)
        self.assertIn(b"Pick up urgent fever medication", edit_resp.data)

        # User 1 cannot self-accept
        vol_page = self.client.get("/volunteer")
        token = self._extract_csrf(vol_page.data)
        self_accept = self.client.post(
            f"/volunteer/accept/{req_id}",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertIn(b"cannot accept your own", self_accept.data)

        self._logout()

        # User 2 registers as volunteer, filters, accepts, and completes
        self._register("Volunteer Sam", "sam@example.com", location="Cedar Lane")
        filtered = self.client.get("/volunteer?category=Medicine&location=Cedar")
        self.assertEqual(filtered.status_code, 200)
        self.assertIn(b"Pick up urgent fever medication", filtered.data)

        token = self._extract_csrf(filtered.data)
        accept_resp = self.client.post(
            f"/volunteer/accept/{req_id}",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(accept_resp.status_code, 200)
        self.assertIn("🔵 Accepted".encode("utf-8"), accept_resp.data)

        token = self._extract_csrf(accept_resp.data)
        complete_resp = self.client.post(
            f"/volunteer/complete/{req_id}",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(complete_resp.status_code, 200)
        self.assertIn("🟢 Completed".encode("utf-8"), complete_resp.data)

        db = get_db_connection()
        try:
            vol = db.fetchone(
                "SELECT v.completed_count FROM Volunteers v JOIN Users u ON v.user_id = u.id WHERE u.email = %s",
                ("sam@example.com",),
            )
            self.assertEqual(vol["completed_count"], 1)
        finally:
            db.close()

    def test_cancel_delete_and_profile_update(self) -> None:
        self._register("Noah Patel", "noah@example.com")
        page = self.client.get("/requests/new")
        token = self._extract_csrf(page.data)
        self.client.post(
            "/requests/new",
            data={
                "csrf_token": token,
                "title": "Carry bookshelf",
                "category": "Carry Items",
                "location": "Oak Ave",
                "description": "Help moving a small shelf.",
            },
            follow_redirects=True,
        )

        db = get_db_connection()
        try:
            req_id = db.fetchone("SELECT id FROM HelpRequests WHERE title = %s", ("Carry bookshelf",))["id"]
        finally:
            db.close()

        my_req = self.client.get("/my-requests")
        token = self._extract_csrf(my_req.data)
        cancel_resp = self.client.post(
            f"/requests/{req_id}/cancel",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertIn("🔴 Cancelled".encode("utf-8"), cancel_resp.data)

        token = self._extract_csrf(cancel_resp.data)
        del_resp = self.client.post(
            f"/requests/{req_id}/delete",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertNotIn(b"Carry bookshelf", del_resp.data)

        # Profile update including password change
        prof_page = self.client.get("/profile")
        token = self._extract_csrf(prof_page.data)
        prof_resp = self.client.post(
            "/profile",
            data={
                "csrf_token": token,
                "name": "Noah P.",
                "email": "noah.updated@example.com",
                "location": "Oakwood Ave",
                "bio": "Weekend helper",
                "avatar_style": "emerald",
                "current_password": "Secret123",
                "new_password": "NewSecret456",
                "confirm_password": "NewSecret456",
            },
            follow_redirects=True,
        )
        self.assertEqual(prof_resp.status_code, 200)
        self.assertIn(b"Noah P.", prof_resp.data)

        self._logout()
        self._login("noah.updated@example.com", "NewSecret456")
        dash = self.client.get("/dashboard")
        self.assertIn(b"Noah P.", dash.data)

    def test_aadhaar_registration_login_and_profile(self) -> None:
        # Invalid Aadhaar rejected on registration
        reg_page = self.client.get("/register")
        token = self._extract_csrf(reg_page.data)
        bad_reg = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": "Riya Sen",
                "email": "riya@example.com",
                "aadhaar_number": "12345",
                "password": "Secret123",
                "confirm_password": "Secret123",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Aadhaar number must be exactly 12 digits", bad_reg.data)

        # Valid Aadhaar registration
        token = self._extract_csrf(bad_reg.data)
        ok_reg = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": "Riya Sen",
                "email": "riya@example.com",
                "aadhaar_number": "9876 5432 1012",
                "location": "Cedar Lane",
                "password": "Secret123",
                "confirm_password": "Secret123",
            },
            follow_redirects=True,
        )
        self.assertEqual(ok_reg.status_code, 200)
        self.assertIn(b"Welcome", ok_reg.data)

        # Profile displays masked Aadhaar
        prof = self.client.get("/profile")
        self.assertIn(b"XXXX-XXXX-1012", prof.data)

        self._logout()

        # Login with Aadhaar number (with spaces)
        login_page = self.client.get("/login?method=aadhaar")
        self.assertIn(b"Aadhaar Number (12 Digits)", login_page.data)
        token = self._extract_csrf(login_page.data)
        aadhaar_login = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "login_method": "aadhaar",
                "identifier": "9876 5432 1012",
                "password": "Secret123",
            },
            follow_redirects=True,
        )
        self.assertEqual(aadhaar_login.status_code, 200)
        self.assertIn(b"Welcome back, Riya Sen!", aadhaar_login.data)

        # Invalid Aadhaar format on login
        self._logout()
        login_page = self.client.get("/login")
        token = self._extract_csrf(login_page.data)
        bad_login = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "login_method": "aadhaar",
                "identifier": "1234",
                "password": "Secret123",
            },
            follow_redirects=True,
        )
        self.assertIn(b"valid 12-digit Aadhaar number", bad_login.data)

    def test_otp_login_and_profile_verification(self) -> None:
        # Register user with Aadhaar and verify profile OTP flow
        reg_page = self.client.get("/register")
        token = self._extract_csrf(reg_page.data)
        self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": "Kiran Rao",
                "email": "kiran@example.com",
                "aadhaar_number": "555566667777",
                "password": "Secret123",
                "confirm_password": "Secret123",
            },
            follow_redirects=True,
        )

        # Profile initially unverified; request OTP and verify
        prof = self.client.get("/profile")
        self.assertIn(b"Unverified", prof.data)
        token = self._extract_csrf(prof.data)
        sent_prof = self.client.post("/profile/otp/send", data={"csrf_token": token}, follow_redirects=True)
        self.assertIn(b"Verification OTP generated!", sent_prof.data)

        db = get_db_connection()
        try:
            otp_row = db.fetchone(
                "SELECT otp_code FROM OTPVerifications WHERE purpose = 'verify_aadhaar' ORDER BY id DESC LIMIT 1"
            )
            self.assertIsNotNone(otp_row)
            prof_otp = otp_row["otp_code"]
        finally:
            db.close()

        token = self._extract_csrf(sent_prof.data)
        verified_prof = self.client.post(
            "/profile/otp/verify",
            data={"csrf_token": token, "otp_code": prof_otp},
            follow_redirects=True,
        )
        self.assertIn(b"Aadhaar verified successfully!", verified_prof.data)

        self._logout()

        # Login with Aadhaar OTP: request OTP
        otp_login_page = self.client.get("/login?method=otp")
        token = self._extract_csrf(otp_login_page.data)
        sent_login = self.client.post(
            "/login/otp/send",
            data={"csrf_token": token, "identifier": "5555 6666 7777"},
            follow_redirects=True,
        )
        self.assertIn(b"OTP Ready for Verification", sent_login.data)

        # Wrong OTP rejected with remaining attempt count
        token = self._extract_csrf(sent_login.data)
        wrong_otp = self.client.post(
            "/login/otp/verify",
            data={"csrf_token": token, "otp_code": "000000"},
            follow_redirects=True,
        )
        self.assertIn(b"Invalid OTP code.", wrong_otp.data)

        # Fetch valid OTP and sign in
        db = get_db_connection()
        try:
            login_otp = db.fetchone(
                "SELECT otp_code FROM OTPVerifications WHERE purpose = 'login' AND consumed = FALSE ORDER BY id DESC LIMIT 1"
            )["otp_code"]
        finally:
            db.close()

        token = self._extract_csrf(wrong_otp.data)
        ok_login = self.client.post(
            "/login/otp/verify",
            data={"csrf_token": token, "otp_code": login_otp},
            follow_redirects=True,
        )
        self.assertEqual(ok_login.status_code, 200)
        self.assertIn(b"OTP verified! Welcome back, Kiran Rao.", ok_login.data)


if __name__ == "__main__":
    unittest.main(verbosity=2)

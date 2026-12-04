# description: tests for the User Authentication microservice acceptance criteria
#
# Made by: Landon Trent
# Created on: 12/4/2026
#
# Run with:  python -m unittest -v
import tempfile
import time
import unittest
from pathlib import Path

from app import create_app

PASSWORD = "correct-horse-battery"


class AuthTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "accounts.json")
        self.client = create_app(self.path).test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def post(self, endpoint, **body):
        response = self.client.post(endpoint, json=body)
        return response.status_code, response.get_json()

    def register(self, username="landon", password=PASSWORD):
        return self.post("/register", username=username, password=password)

    def login(self, username="landon", password=PASSWORD):
        return self.post("/login", username=username, password=password)


class CreateAccount(AuthTestCase):
    """Story 1: Create Account"""

    def test_new_username_and_valid_password_creates_the_account(self):
        code, body = self.register()
        self.assertEqual(code, 201)
        self.assertEqual((body["status"], body["username"]), ("success", "landon"))

    def test_taken_username_is_rejected_ignoring_case(self):
        self.register("landon")
        code, body = self.register("LANDON")
        self.assertEqual(code, 409)
        self.assertIn("already taken", body["message"])

    def test_invalid_usernames_and_passwords_are_rejected(self):
        cases = [("ab", PASSWORD), ("has space", PASSWORD), ("x" * 31, PASSWORD),
                 ("landon", "short"), ("landon", "x" * 129), ("", PASSWORD), ("landon", "")]
        for username, password in cases:
            with self.subTest(username=username, password=password[:6]):
                code, body = self.register(username, password)
                self.assertEqual((code, body["status"]), (400, "error"))

    def test_missing_fields_are_rejected(self):
        self.assertEqual(self.post("/register", username="landon")[0], 400)
        self.assertEqual(self.post("/register", password=PASSWORD)[0], 400)

    def test_confidentiality_password_is_never_stored_or_returned_in_plain_text(self):
        _, registered = self.register()
        _, logged_in = self.login()
        stored = Path(self.path).read_text(encoding="utf-8")
        self.assertNotIn(PASSWORD, stored)
        self.assertIn("passwordHash", stored)
        self.assertNotIn(PASSWORD, str(registered))
        self.assertNotIn(PASSWORD, str(logged_in))
        self.assertNotIn("passwordHash", str(registered) + str(logged_in))

    def test_accounts_survive_a_restart(self):
        self.register()
        restarted = create_app(self.path).test_client()
        response = restarted.post("/login", json={"username": "landon", "password": PASSWORD})
        self.assertEqual(response.status_code, 200)


class LogIn(AuthTestCase):
    """Story 2: Log In"""

    def test_correct_password_returns_a_session_token(self):
        self.register()
        code, body = self.login()
        self.assertEqual(code, 200)
        self.assertTrue(len(body["token"]) >= 32)
        self.assertEqual(body["username"], "landon")

    def test_username_is_not_case_sensitive_at_login(self):
        self.register("Landon")
        self.assertEqual(self.login("landon")[0], 200)
        self.assertEqual(self.login("LANDON")[1]["username"], "Landon")

    def test_wrong_password_returns_an_error_and_no_token(self):
        self.register()
        code, body = self.login(password="wrong-password")
        self.assertEqual(code, 401)
        self.assertNotIn("token", body)

    def test_unknown_user_gets_the_same_message_as_a_wrong_password(self):
        self.register()
        _, wrong_password = self.login(password="wrong-password")
        code, unknown_user = self.login("nobody")
        self.assertEqual(code, 401)
        self.assertEqual(wrong_password["message"], unknown_user["message"])

    def test_each_login_gets_a_different_token(self):
        self.register()
        self.assertNotEqual(self.login()[1]["token"], self.login()[1]["token"])

    def test_performance_login_within_2_seconds(self):
        self.register()
        start = time.perf_counter()
        code, _ = self.login()
        self.assertLess(time.perf_counter() - start, 2.0)
        self.assertEqual(code, 200)


class Sessions(AuthTestCase):
    def test_verify_accepts_a_real_token_and_rejects_a_fake_one(self):
        self.register()
        token = self.login()[1]["token"]
        self.assertEqual(self.post("/verify", token=token)[1],
                         {"status": "success", "valid": True, "username": "landon"})
        self.assertEqual(self.post("/verify", token="fake")[1],
                         {"status": "success", "valid": False})

    def test_logout_ends_the_session(self):
        self.register()
        token = self.login()[1]["token"]
        self.assertEqual(self.post("/logout", token=token)[0], 200)
        self.assertIs(self.post("/verify", token=token)[1]["valid"], False)

    def test_expired_sessions_are_not_valid(self):
        client = create_app(self.path, session_seconds=0).test_client()
        client.post("/register", json={"username": "landon", "password": PASSWORD})
        token = client.post("/login", json={"username": "landon", "password": PASSWORD}).get_json()["token"]
        valid = client.post("/verify", json={"token": token}).get_json()["valid"]
        self.assertIs(valid, False)

    def test_verify_needs_a_token(self):
        self.assertEqual(self.post("/verify")[0], 400)


class General(AuthTestCase):
    def test_service_keeps_working_after_bad_requests(self):
        self.client.post("/login", data="nonsense", content_type="text/plain")
        self.assertEqual(self.register()[0], 201)

    def test_unknown_path_and_wrong_method_return_json_errors(self):
        self.assertEqual(self.client.get("/nope").get_json()["status"], "error")
        self.assertEqual(self.client.get("/login").status_code, 405)


if __name__ == "__main__":
    unittest.main()

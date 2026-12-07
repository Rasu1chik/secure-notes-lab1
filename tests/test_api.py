import secrets
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

import jwt

from app import create_app


class ApiTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "test.sqlite3"
        self.key = secrets.token_hex(32)
        self.password = secrets.token_urlsafe(24)
        self.config = {
            "TESTING": True,
            "DATABASE": self.database,
            "JWT_SIGNING_KEY": self.key,
        }
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def create_user(self, username):
        result = self.app.test_cli_runner().invoke(
            args=["create-user", username], input=f"{self.password}\n{self.password}\n"
        )
        self.assertEqual(result.exit_code, 0, result.output)

    def login(self, username, password):
        return self.client.post(
            "/auth/login", json={"username": username, "password": password}
        )

    def sign_in(self, username):
        self.create_user(username)
        response = self.login(username, self.password)
        self.assertEqual(response.status_code, 200, response.get_json())
        return {"Authorization": f"Bearer {response.get_json()['access_token']}"}

    def test_login_returns_a_short_lived_bearer_token(self):
        self.create_user("o'connor")
        response = self.login("o'connor", self.password)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        body = response.get_json()
        self.assertEqual(body["token_type"], "Bearer")
        self.assertEqual(body["expires_in"], 900)
        claims = jwt.decode(
            body["access_token"], self.key, algorithms=["HS256"],
            issuer="secure-notes", audience="secure-notes-api",
        )
        self.assertEqual(claims["exp"] - claims["iat"], 900)

    def test_password_is_stored_as_a_scrypt_hash(self):
        self.create_user("writer")
        with closing(sqlite3.connect(self.database)) as connection:
            stored, = connection.execute(
                "SELECT password_hash FROM users WHERE username = ?", ("writer",)
            ).fetchone()
        self.assertTrue(stored.startswith("scrypt:"))
        self.assertNotIn(self.password, stored)

    def test_unknown_user_and_wrong_password_return_same_error(self):
        self.create_user("writer")
        wrong_password = secrets.token_urlsafe(24)
        rejected = self.login("writer", wrong_password)
        unknown = self.login("unknown", wrong_password)
        self.assertEqual(rejected.status_code, 401)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(rejected.get_json(), unknown.get_json())

    def test_invalid_login_body_returns_400(self):
        response = self.client.post("/auth/login", json={"username": ["writer"]})
        self.assertEqual(response.status_code, 400)

    def test_both_data_methods_require_a_token(self):
        for method in ("GET", "POST"):
            with self.subTest(method=method):
                response = self.client.open("/api/data", method=method)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.headers["WWW-Authenticate"], "Bearer")

    def test_malformed_token_is_rejected(self):
        response = self.client.get("/api/data", headers={"Authorization": "Bearer invalid"})
        self.assertEqual(response.status_code, 401)

    def test_expired_token_is_rejected(self):
        self.create_user("writer")
        now = int(time.time())
        token = jwt.encode(
            {"sub": "1", "iat": now - 901, "exp": now - 1,
             "iss": "secure-notes", "aud": "secure-notes-api"},
            self.key, algorithm="HS256",
        )
        response = self.client.get("/api/data", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(response.status_code, 401)

    def test_token_from_another_signing_key_is_rejected(self):
        self.create_user("writer")
        now = int(time.time())
        token = jwt.encode(
            {"sub": "1", "iat": now, "exp": now + 900,
             "iss": "secure-notes", "aud": "secure-notes-api"},
            secrets.token_hex(32), algorithm="HS256",
        )
        response = self.client.get("/api/data", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(response.status_code, 401)

    def test_note_is_persisted_and_escaped_on_create_and_read(self):
        headers = self.sign_in("writer")
        text = "Цена < 100 & доставка по адресу O'Connor"
        expected = {"id": 1, "text": "Цена &lt; 100 &amp; доставка по адресу O&#x27;Connor"}
        created = self.client.post("/api/data", headers=headers, json={"text": text})
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.get_json(), expected)
        self.assertEqual(created.mimetype, "application/json")
        self.assertEqual(created.headers["X-Content-Type-Options"], "nosniff")
        with closing(sqlite3.connect(self.database)) as connection:
            stored, = connection.execute("SELECT text FROM notes WHERE id = ?", (1,)).fetchone()
        self.assertEqual(stored, text)
        restarted = create_app(self.config).test_client()
        fetched = restarted.get("/api/data", headers=headers)
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.get_json(), {"items": [expected]})

    def test_user_only_sees_own_records(self):
        first = self.sign_in("writer")
        second = self.sign_in("reader")
        created = self.client.post("/api/data", headers=first, json={"text": "Личная запись"})
        self.assertEqual(created.status_code, 201)
        self.assertEqual(self.client.get("/api/data", headers=second).get_json(), {"items": []})

    def test_empty_or_overlong_note_is_rejected(self):
        headers = self.sign_in("writer")
        for text in ("   ", 42, "a" * 501):
            with self.subTest(text_type=type(text).__name__):
                response = self.client.post("/api/data", headers=headers, json={"text": text})
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/api/data", headers=headers).get_json(), {"items": []})

    def test_oversized_request_body_is_rejected(self):
        headers = self.sign_in("writer")
        response = self.client.post("/api/data", headers=headers, json={"text": "a" * 17000})
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.mimetype, "application/json")

    def test_factory_rejects_short_signing_key(self):
        with self.assertRaises(RuntimeError):
            create_app(self.config | {"JWT_SIGNING_KEY": "too short"})

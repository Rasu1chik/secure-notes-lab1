import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path

import click
import jwt
from flask import Blueprint, Flask, current_app, g, request
from flask.cli import with_appcontext
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

ISSUER = "secure-notes"
AUDIENCE = "secure-notes-api"
JWT_ALGORITHM = "HS256"
TOKEN_LIFETIME_SECONDS = 900
SCRYPT_METHOD = "scrypt:32768:8:1"
BEARER_SCHEME = "Bearer"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS notes_by_owner ON notes (owner_id, id);
"""

auth = Blueprint("auth", __name__, url_prefix="/auth")
api = Blueprint("api", __name__, url_prefix="/api")


def get_database():
    if "database" not in g:
        connection = sqlite3.connect(current_app.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.database = connection
    return g.database


def close_database(_error):
    connection = g.pop("database", None)
    if connection is not None:
        connection.close()


def valid_text(value, limit):
    return isinstance(value, str) and 1 <= len(value) <= limit and value.isprintable()


@click.command("create-user")
@click.argument("username")
@with_appcontext
def create_user(username):
    username = username.strip()
    if not valid_text(username, 64):
        raise click.BadParameter("Enter a username of 1 to 64 characters.", param_hint="username")

    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    if not valid_text(password, 256) or len(password) < 12:
        raise click.ClickException("Enter a password of 12 to 256 printable characters.")

    password_hash = generate_password_hash(password, method=SCRYPT_METHOD)
    connection = get_database()
    try:
        with connection:
            connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )
    except sqlite3.IntegrityError as error:
        raise click.ClickException("Username already exists.") from error
    click.echo("User created.")


@auth.post("/login")
def login():
    credentials = request.get_json(silent=True)
    if not isinstance(credentials, dict):
        return {"error": "json_object_required"}, 400

    username = credentials.get("username")
    password = credentials.get("password")
    if not valid_text(username, 64) or not valid_text(password, 256):
        return {"error": "invalid_login_body"}, 400

    user = get_database().execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username.strip(),)
    ).fetchone()
    if user is None:
        # При неизвестном логине тоже выполняем scrypt для сопоставимого времени ответа.
        password_hash = current_app.config["DUMMY_PASSWORD_HASH"]
    else:
        password_hash = user["password_hash"]
    password_matches = check_password_hash(password_hash, password)
    if user is None or not password_matches:
        return {"error": "invalid_credentials"}, 401

    issued_at = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": str(user["id"]),
            "iat": issued_at,
            "exp": issued_at + timedelta(seconds=TOKEN_LIFETIME_SECONDS),
            "iss": ISSUER,
            "aud": AUDIENCE,
        },
        current_app.config["JWT_SIGNING_KEY"],
        algorithm=JWT_ALGORITHM,
    )
    return {
        "access_token": token,
        "token_type": BEARER_SCHEME,
        "expires_in": TOKEN_LIFETIME_SECONDS,
    }


@api.before_request
def require_token():
    unauthorized = (
        {"error": "valid_bearer_token_required"},
        401,
        {"WWW-Authenticate": BEARER_SCHEME},
    )
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != BEARER_SCHEME.lower() or not token:
        return unauthorized

    try:
        claims = jwt.decode(
            token,
            current_app.config["JWT_SIGNING_KEY"],
            algorithms=[JWT_ALGORITHM],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "iat", "exp", "iss", "aud"]},
        )
    except jwt.InvalidTokenError:
        return unauthorized
    g.user_id = claims["sub"]


@api.get("/data")
def get_notes():
    rows = get_database().execute(
        "SELECT id, text FROM notes WHERE owner_id = ? ORDER BY id", (g.user_id,)
    )
    notes = [{"id": row["id"], "text": escape(row["text"])} for row in rows]
    return {"items": notes}


@api.post("/data")
def add_note():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return {"error": "json_object_required"}, 400

    text = payload.get("text")
    if isinstance(text, str):
        text = text.strip()
    if not valid_text(text, 500):
        return {"error": "invalid_text"}, 400

    connection = get_database()
    with connection:
        cursor = connection.execute(
            "INSERT INTO notes (owner_id, text) VALUES (?, ?)", (g.user_id, text)
        )
    return {"id": cursor.lastrowid, "text": escape(text)}, 201


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.from_mapping(
        DATABASE=os.environ.get("LAB1_DATABASE") or Path(app.instance_path) / "notes.sqlite3",
        JWT_SIGNING_KEY=os.environ.get("LAB1_JWT_SECRET", ""),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if config is not None:
        app.config.update(config)

    key = app.config["JWT_SIGNING_KEY"]
    if not isinstance(key, str) or not key.isascii() or len(key) < 32:
        raise RuntimeError("Set LAB1_JWT_SECRET to at least 32 random ASCII characters.")
    app.config["DUMMY_PASSWORD_HASH"] = generate_password_hash(
        secrets.token_hex(32), method=SCRYPT_METHOD
    )

    @app.after_request
    def set_response_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(HTTPException)
    def json_http_error(error):
        response = error.get_response()
        response.set_data(app.json.dumps({"error": error.name}))
        response.mimetype = "application/json"
        return response

    app.teardown_appcontext(close_database)
    app.cli.add_command(create_user)
    app.register_blueprint(auth)
    app.register_blueprint(api)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    with app.app_context():
        get_database().executescript(SCHEMA)
    return app

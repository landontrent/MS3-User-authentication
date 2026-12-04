# description: User Authentication microservice (REST API, JSON over HTTP)
#
# Made by: Landon Trent
# Created on: 12/4/2026
#
import json
import os
import re
import secrets
import tempfile
import threading
import time

from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

PORT = 5004
DEFAULT_DATA_FILE = os.path.join("data", "accounts.json")
SESSION_SECONDS = 24 * 60 * 60
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,30}$")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
BAD_LOGIN_MESSAGE = "Invalid username or password"
# Checked when a username does not exist, so a wrong username and a wrong
# password take about the same time.
DUMMY_HASH = generate_password_hash("not-a-real-password")


class BadRequest(Exception):
    pass


def error(message, code=400):
    return jsonify({"status": "error", "message": message}), code


def load_accounts(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def save_accounts(path, accounts):
    folder = os.path.dirname(path) or "."
    os.makedirs(folder, exist_ok=True)
    handle, temp_path = tempfile.mkstemp(dir=folder, suffix=".tmp")
    with os.fdopen(handle, "w", encoding="utf-8") as file:
        json.dump(accounts, file, indent=2)
    os.replace(temp_path, path)


def read_body():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise BadRequest("Request body must be a JSON object")
    return body


def read_text(body, name):
    value = body.get(name)
    if not isinstance(value, str) or not value:
        raise BadRequest(f"{name} is required and must be text")
    return value


def check_new_account(username, password):
    if not USERNAME_PATTERN.match(username):
        raise BadRequest("Username must be 3 to 30 letters, numbers, or underscores")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise BadRequest(
            f"Password must be {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters")


def create_app(data_file=None, session_seconds=SESSION_SECONDS):
    app = Flask(__name__)
    path = data_file or os.environ.get("AUTH_DATA", DEFAULT_DATA_FILE)
    lock = threading.Lock()
    sessions = {}  # token -> {"username": ..., "expires": ...}; cleared on restart

    def username_for(token):
        session = sessions.get(token)
        if session and session["expires"] > time.time():
            return session["username"]
        sessions.pop(token, None)
        return None

    @app.post("/register")
    def register():
        try:
            body = read_body()
            username = read_text(body, "username").strip()
            password = read_text(body, "password")
            check_new_account(username, password)
        except BadRequest as problem:
            return error(str(problem))
        key = username.lower()
        password_hash = generate_password_hash(password)
        with lock:
            accounts = load_accounts(path)
            if key in accounts:
                return error("That username is already taken", 409)
            accounts[key] = {"username": username, "passwordHash": password_hash}
            save_accounts(path, accounts)
        return jsonify({"status": "success", "message": "Account created",
                        "username": username}), 201

    @app.post("/login")
    def login():
        try:
            body = read_body()
            username = read_text(body, "username").strip()
            password = read_text(body, "password")
        except BadRequest as problem:
            return error(str(problem))
        with lock:
            account = load_accounts(path).get(username.lower())
        stored_hash = account["passwordHash"] if account else DUMMY_HASH
        if not check_password_hash(stored_hash, password) or not account:
            return error(BAD_LOGIN_MESSAGE, 401)
        token = secrets.token_urlsafe(32)
        sessions[token] = {"username": account["username"],
                           "expires": time.time() + session_seconds}
        return jsonify({"status": "success", "token": token,
                        "username": account["username"],
                        "expiresInSeconds": session_seconds})

    @app.post("/verify")
    def verify():
        try:
            token = read_text(read_body(), "token")
        except BadRequest as problem:
            return error(str(problem))
        username = username_for(token)
        if username is None:
            return jsonify({"status": "success", "valid": False})
        return jsonify({"status": "success", "valid": True, "username": username})

    @app.post("/logout")
    def logout():
        try:
            token = read_text(read_body(), "token")
        except BadRequest as problem:
            return error(str(problem))
        sessions.pop(token, None)
        return jsonify({"status": "success", "message": "Logged out"})

    @app.errorhandler(404)
    def not_found(_):
        return error("Unknown endpoint. Use /register, /login, /verify, or /logout", 404)

    @app.errorhandler(405)
    def wrong_method(_):
        return error("Wrong HTTP method. These endpoints take POST", 405)

    @app.errorhandler(500)
    def server_error(_):
        return error("Something went wrong on the server", 500)

    return app


def main() -> None:
    """Start the HTTP service"""
    create_app().run(port=PORT)


if __name__ == "__main__":
    main()

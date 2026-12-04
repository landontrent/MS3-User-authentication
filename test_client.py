# description: small test program that calls the User Authentication microservice
#
# Made by: Landon Trent
# Created on: 12/4/2026
#
# 1. In one terminal:   python app.py
# 2. In another:        python test_client.py
#

import json
import secrets
import urllib.error
import urllib.request

BASE = "http://localhost:5004"


def call(path, body):
    request = urllib.request.Request(BASE + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as problem:
        return problem.code, json.load(problem)


def show(title, result):
    status, out = result
    print(f"--- {title}  (HTTP {status})")
    print(json.dumps(out, indent=2))
    return out


if __name__ == "__main__":
    username = "demo_" + secrets.token_hex(3)
    password = "correct-horse-battery"
    show("Story 1: create an account", call("/register", {"username": username, "password": password}))
    show("Story 1: username already taken", call("/register", {"username": username, "password": password}))
    show("Story 1: password too short", call("/register", {"username": "someone", "password": "short"}))
    login = show("Story 2: log in", call("/login", {"username": username, "password": password}))
    show("Story 2: wrong password", call("/login", {"username": username, "password": "wrong-password"}))
    show("Verify the session token", call("/verify", {"token": login["token"]}))
    show("Log out", call("/logout", {"token": login["token"]}))
    show("Verify after logout", call("/verify", {"token": login["token"]}))

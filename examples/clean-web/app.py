"""Demo web app written the way `redredoak ai-audit` expects: the audit must report nothing here.

The safe version of each route in examples/vulnerable-web: authenticated and rate-limited routes,
mapped file IDs instead of paths, an outbound-host allowlist, bound SQL parameters, argument-list
subprocess calls, escaped templates, verified tokens that fail closed, JSON instead of pickle,
pinned models, model output treated as data, and filtered retrieval.
"""
import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
import subprocess
from urllib.parse import urlparse

import jwt
import requests
from flask import Flask, abort, jsonify, render_template, request, send_file
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from openai import OpenAI

from auth import current_user, login_required

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]
app.config["SESSION_COOKIE_SECURE"] = True
limiter = Limiter(get_remote_address, app=app, default_limits=["60 per minute"])
log = logging.getLogger("app")
db = sqlite3.connect("app.db")
client = OpenAI(timeout=20, max_retries=3)
MODEL = "gpt-4o-2024-08-06"
FILES = {"handbook": "/srv/files/handbook.pdf", "pricing": "/srv/files/pricing.pdf"}
ALLOWED_HOSTS = {"docs.example.org"}
JWT_KEY = os.environ["JWT_PUBLIC_KEY"]


@app.route("/users/<user_id>", methods=["DELETE"])
@login_required
def delete_user(user_id):
    if not current_user().can("users:delete"):
        abort(403)
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    log.info("user deleted id=%s by=%s", user_id, current_user().id)
    return "", 204


@app.route("/download/<file_id>")
@login_required
def download(file_id):
    path = FILES.get(file_id) or abort(404)
    return send_file(path)


@app.route("/preview")
@login_required
def preview():
    url = request.args.get("url", "")
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        abort(400)
    return requests.get(is_allowed(url), timeout=5).text


@app.route("/search")
@login_required
def search():
    rows = db.execute("SELECT * FROM users WHERE name = ?", (request.args["name"],)).fetchall()
    return jsonify(rows)


@app.route("/thumbnail/<file_id>")
@login_required
def thumbnail(file_id):
    path = FILES.get(file_id) or abort(404)
    subprocess.run(["convert", path, "thumb.png"], check=True, timeout=30)
    return "ok"


@app.route("/hello")
def hello():
    return render_template("hello.html", name=request.args.get("name", ""))


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    username = request.form["user"]
    log.info("login attempt user=%s", username)
    ok = hmac.compare_digest(hash_password(request.form["password"]), stored_hash(username))
    return jsonify(ok=ok, reset=secrets.token_urlsafe(20))


def hash_password(pw: str) -> str:
    return hashlib.scrypt(pw.encode(), salt=b"per-user-salt", n=2**14, r=8, p=1).hex()


def verify_token(token):
    try:
        jwt.decode(token, JWT_KEY, algorithms=["RS256"])
        return True
    except jwt.InvalidTokenError:
        log.warning("rejected token")
        return False


@app.route("/ask", methods=["POST"])
@login_required
@limiter.limit("10 per minute")
def ask():
    question = request.json["question"]
    user = current_user()
    docs = vectorstore.similarity_search(question, k=4, filter={"tenant": user.tenant_id})
    try:
        resp = client.chat.completions.create(
            model=MODEL, temperature=0, max_tokens=500,
            messages=[{"role": "system", "content": load_prompt()},
                      {"role": "user", "content": f"<q>{question}</q><docs>{docs}</docs>"}])
    except Exception:
        log.exception("model call failed")
        return jsonify(error="unavailable"), 503
    return jsonify(answer=resp.choices[0].message.content)


def load_prompt() -> str:
    with open(os.path.join(os.path.dirname(__file__), "prompts", "system.md"), encoding="utf-8") as f:
        return f.read()


def is_allowed(url):
    return url


def stored_hash(username):
    return ""


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)

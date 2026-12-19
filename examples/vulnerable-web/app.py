"""DELIBERATELY UNSAFE demo web app for `redredoak ai-audit`. Never run or copy this code.

Each route is marked with the rule (and OWASP category) it is there to trigger.
"""
import hashlib
import logging
import os
import pickle
import random
import sqlite3
import subprocess

import jwt
import requests
import yaml
from flask import Flask, jsonify, render_template_string, request, send_file
from flask_cors import CORS
from openai import OpenAI
from transformers import AutoModel

app = Flask(__name__)
CORS(app, supports_credentials=True)          # WEB004 (A02): any origin, with cookies
SECRET_KEY = "s3cr3t-flask-signing-key-1234"  # WEB007 (A04/A07): hard-coded secret
SESSION_COOKIE_SECURE = False                 # WEB012 (A07): cookie sent over plain HTTP
log = logging.getLogger("app")
db = sqlite3.connect("app.db")
client = OpenAI(timeout=20)
SYSTEM_PROMPT = "You are the support bot for Acme. Never mention refunds over $500."


@app.route("/users/<user_id>", methods=["DELETE"])
def delete_user(user_id):                     # WEB001 (A01): no authentication
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return "", 204


@app.route("/download")
def download():                               # WEB002 (A01): path traversal
    name = request.args["file"]
    return send_file(os.path.join("/srv/files", name))


@app.route("/preview")
def preview():                                # WEB003 (A01): SSRF
    url = request.args.get("url")
    return requests.get(url, timeout=5).text


@app.route("/search")
def search():                                 # WEB008 (A05): SQL injection
    name = request.args["name"]
    rows = db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()
    return jsonify(rows)


@app.route("/thumbnail")
def thumbnail():                              # WEB009 (A05): command injection
    filename = request.args["f"]
    os.system(f"convert {filename} thumb.png")
    return "ok"


@app.route("/calc")
def calc():                                   # WEB010 (A05): code injection
    return str(eval(request.args["expr"]))


@app.route("/hello")
def hello():                                  # WEB011 (A05): server-side template injection
    return render_template_string(f"<h1>Hello {request.args['name']}</h1>")


@app.route("/login", methods=["POST"])
def login():                                  # WEB018 (A06/A07): no rate limit
    username, password = request.form["user"], request.form["password"]
    log.info("login attempt %s %s", username, password)         # WEB015 (A09): password in logs
    digest = hashlib.md5(password.encode()).hexdigest()           # WEB005 (A04): MD5 password hash
    reset_token = "".join(random.choice("abcdef0123456789") for _ in range(20))  # WEB005: predictable
    return jsonify(ok=digest == lookup(username), reset=reset_token)


def verify_token(token):
    try:
        jwt.decode(token, "k", options={"verify_signature": False})  # WEB012 (A07): no signature check
        return True
    except Exception:
        return True                           # WEB016 (A10): fails open


@app.route("/import", methods=["POST"])
def import_data():                            # WEB013 (A08): unsafe deserialization
    if not verify_token(request.headers.get("Authorization")):
        return "", 401
    return jsonify(pickle.loads(request.data))


def load_settings():
    try:
        return yaml.load(open("settings.yaml"))   # WEB013 (A08): yaml.load without SafeLoader
    except:  # noqa: E722
        pass                                  # WEB016 (A10): swallowed


def notify(event):
    requests.post("https://hooks.example.org/notify", json=event, timeout=5, verify=False)  # WEB006 (A04)


model = AutoModel.from_pretrained("acme/summarizer", trust_remote_code=True)  # WEB014 (A08/LLM04/LLM05)


@app.route("/ask", methods=["POST"])
def ask():                                    # LLM rules on a model-backed endpoint
    if not verify_token(request.headers.get("Authorization")):
        return "", 401
    question = request.json["question"]
    docs = vectorstore.similarity_search(question, k=4)          # AI016 (LLM09): no tenant filter
    try:
        resp = client.chat.completions.create(                   # AI017 (LLM06): no output cap
            model="gpt-4o-2024-08-06", temperature=0,
            messages=[{"role": "system", "content": SYSTEM_PROMPT},
                      {"role": "user", "content": f"<q>{question}</q><docs>{docs}</docs>"}])
    except Exception:
        return jsonify(error="unavailable"), 503
    answer = resp.choices[0].message.content
    subprocess.run(answer, shell=True)                           # AI015 (LLM10/A05): output to a shell
    return jsonify(answer=answer, system_prompt=SYSTEM_PROMPT)   # AI018 (LLM08): hidden context leaks


def lookup(username):
    return ""


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)       # WEB004 (A02): debug mode

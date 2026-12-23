"""Offline tests for the OWASP rules (appsec.py), the OWASP report (owasp.py) and the PR comment
(pr_comment.py):  python test_owasp.py

Unit tests: every rule WEB001-WEB018 and AI015-AI018 with a case it must catch and a safe case it
must leave alone. Functional tests: examples/vulnerable-web and vulnerable-agent together fail every
one of the 20 OWASP categories; examples/clean-web and clean-agent pass all 20; the CLI writes the
three OWASP reports; the action step exposes them; the PR comment is posted once and then updated.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import aiaudit
import owasp
import pr_comment
from test_aiaudit import CLEAN, CLEAN_WEB, HERE, VULN, VULN_WEB, hits, run

ROUTE = "from flask import Flask, request\napp = Flask(__name__)\n"


def rules(r):
    return {f["rule"] for f in r["findings"]}


class AccessControl(unittest.TestCase):  # A01
    def test_web001_unauthenticated_state_change(self):
        r = run({"a.py": ROUTE + "@app.route('/items/<i>', methods=['POST'])\ndef save(i):\n    db.save(i)\n"
                                 "@app.delete('/x')\ndef rm():\n    pass\n"})
        self.assertEqual(len(hits(r, "WEB001")), 2)

    def test_web001_authenticated_read_only_or_public(self):
        r = run({"a.py": ROUTE + "@app.route('/items/<i>', methods=['POST'])\n@login_required\ndef save(i):\n    db.save(i)\n"
                                 "@app.post('/y')\ndef y(user=Depends(get_current_user)):\n    pass\n"
                                 "@app.route('/z', methods=['PUT'])\ndef z():\n    if not current_user.can('z'):\n        abort(403)\n"
                                 "@app.route('/list')\ndef ls():\n    return 'x'\n"
                                 "@app.post('/login')\ndef login():\n    pass\n"})
        self.assertEqual(hits(r, "WEB001"), [])

    def test_web002_path_traversal(self):
        bad = run({"a.py": ROUTE + "@app.route('/f')\ndef f():\n    return open(request.args['p']).read()\n"
                                   "@app.route('/g/<name>')\ndef g(name):\n    return send_file(os.path.join('/srv', name))\n"})
        self.assertEqual({f["line"] for f in hits(bad, "WEB002")}, {5, 8})
        ok = run({"a.py": ROUTE + "FILES = {'a': '/srv/a'}\n@app.route('/f/<i>')\ndef f(i):\n    return send_file(FILES.get(i))\n"
                                  "@app.route('/g/<n>')\ndef g(n):\n    return open(os.path.join('/srv', secure_filename(n))).read()\n"
                                  "def helper(path):\n    return open(path).read()\n"})
        self.assertEqual(hits(ok, "WEB002"), [])

    def test_web001_skips_django_views_no_urlconf_routes(self):
        views = ("from rest_framework.decorators import api_view\n"
                 "@api_view(['POST'])\ndef live(request):\n    db.save(request.data)\n"
                 "@api_view(['POST'])\ndef dead(request):\n    db.save(request.data)\n")
        urls = ("from django.urls import path\nfrom app import views\n"
                "urlpatterns = [path('live', views.live)]\n")
        r = run({"app/views.py": views, "app/urls.py": urls})
        self.assertEqual([f["line"] for f in hits(r, "WEB001")], [3])
        # without any urls.py nothing is known about routing: every view still counts
        r = run({"app/views.py": views})
        self.assertEqual(len(hits(r, "WEB001")), 2)

    def test_web002_file_response_with_file_object_or_path(self):
        dj = ("from io import BytesIO\nfrom django.http import FileResponse\n"
              "from rest_framework.decorators import api_view\n"
              "@api_view(['GET'])\ndef doc(request, doc_id):\n"
              "    pdf = render(Doc.objects.get(pk=doc_id))\n"
              "    return FileResponse(BytesIO(pdf), filename=f'doc-{doc_id}.pdf')\n"
              "@api_view(['GET'])\ndef doc2(request, doc_id):\n"
              "    buf = BytesIO(render(doc_id))\n    return FileResponse(buf)\n")
        self.assertEqual(hits(run({"v.py": dj}), "WEB002"), [])
        star = ("from fastapi import FastAPI\nfrom starlette.responses import FileResponse\n"
                "app = FastAPI()\n@app.get('/f/{name}')\ndef f(name: str):\n"
                "    return FileResponse('/srv/' + name)\n"
                "@app.get('/g/{name}')\ndef g(name: str):\n    return FileResponse(open(name, 'rb'))\n")
        self.assertEqual({f["line"] for f in hits(run({"s.py": star}), "WEB002")}, {6, 9})

    def test_web003_ssrf(self):
        bad = run({"a.py": ROUTE + "import requests\n@app.route('/p')\ndef p():\n    u = request.args['u']\n"
                                   "    return requests.get(u, timeout=3).text\n"})
        self.assertEqual(len(hits(bad, "WEB003")), 1)
        ok = run({"a.py": ROUTE + "import requests\n@app.route('/p')\ndef p():\n    u = request.args['u']\n"
                                  "    return requests.get(validate_url(u), timeout=3).text\n"
                                  "def fetch(url):\n    return requests.get(url, timeout=3)\n"})
        self.assertEqual(hits(ok, "WEB003"), [])


class Misconfiguration(unittest.TestCase):  # A02
    def test_web004(self):
        r = run({"a.py": "app.run(debug=True)\nDEBUG = True\nALLOWED_HOSTS = ['*']\nCORS(app, supports_credentials=True)\n"
                         "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n",
                 "settings.yaml": "debug: true\n"})
        sev = sorted(f["severity"] for f in hits(r, "WEB004"))
        self.assertEqual(sev, ["HIGH", "LOW", "MEDIUM", "MEDIUM", "MEDIUM", "MEDIUM"])

    def test_web004_safe(self):
        r = run({"a.py": "app.run(debug=False)\nDEBUG = os.environ.get('DEBUG') == '1'\nALLOWED_HOSTS = ['x.org']\n"
                         "CORS(app, origins=['https://x.org'], supports_credentials=True)\n",
                 "settings.yaml": "debug: false\n"})
        self.assertEqual(hits(r, "WEB004"), [])

    def test_web004_pull_request_target(self):
        r = run({".github/workflows/w.yml": "on:\n  pull_request_target:\n"})
        self.assertEqual(len(hits(r, "WEB004")), 1)


class Crypto(unittest.TestCase):  # A04
    def test_web005(self):
        r = run({"a.py": "import hashlib, random\nh = hashlib.md5(password.encode())\ne = hashlib.sha1(data)\n"
                         "c = DES.new(k)\nsession_token = random.choice(chars)\n",
                 "b.js": "const h = crypto.createHash('md5');\nconst token = Math.random().toString(36);\n"})
        got = sorted((f["file"], f["severity"]) for f in hits(r, "WEB005"))
        self.assertEqual(got, [("a.py", "HIGH"), ("a.py", "MEDIUM"), ("a.py", "MEDIUM"), ("a.py", "MEDIUM"),
                               ("b.js", "MEDIUM"), ("b.js", "MEDIUM")])

    def test_web005_safe(self):
        r = run({"a.py": "import hashlib, secrets, random\nh = hashlib.sha256(x)\netag = hashlib.md5(b, usedforsecurity=False)\n"
                         "token = secrets.token_urlsafe(16)\nsample = random.choice(items)\n"})
        self.assertEqual(hits(r, "WEB005"), [])

    def test_web006(self):
        r = run({"a.py": "requests.get(u, verify=False, timeout=1)\nctx = ssl._create_unverified_context()\nVERIFY_SSL = False\n",
                 "b.js": "const agent = new https.Agent({ rejectUnauthorized: false });\n"})
        self.assertEqual(len(hits(r, "WEB006")), 4)
        self.assertEqual(hits(run({"a.py": "requests.get(u, verify='/ca.pem', timeout=1)\n"}), "WEB006"), [])

    def test_web007(self):
        r = run({"a.py": "SECRET_KEY = 'f8a7Gd92kLq0pZ'\ndb_password = 'Winter2026!!'\nAWS = '" + "AKIA" + "Q" * 16 + "'\n",
                 "c.yaml": "smtp_password: hunter22hunter\n",
                 "d.js": "const apiKey = 'live_9fQ2xkP0aL7';\n"})
        self.assertEqual(len(hits(r, "WEB007", "CRITICAL")), 5)
        self.assertNotIn("Winter2026", json.dumps(r["findings"]))  # masked

    def test_web007_safe(self):
        r = run({"a.py": "SECRET_KEY = os.environ['SECRET_KEY']\npassword = ''\napi_key_env = 'OPENAI_API_KEY'\n"
                         "token = 'YOUR_TOKEN_HERE'\nmax_tokens = 'unlimited-ish'\n",
                 "c.yaml": "password: ${DB_PASSWORD}\napi_key_env: OPENAI_API_KEY\ntokenizer: bert-base-uncased\n",
                 "d.js": "const apiKey = process.env.API_KEY || 'fallback-value';\n"})
        self.assertEqual(hits(r, "WEB007"), [])


class Injection(unittest.TestCase):  # A05
    def test_web008_sql(self):
        r = run({"a.py": ROUTE + "@app.route('/s')\ndef s():\n    n = request.args['n']\n"
                                 "    db.execute(f\"SELECT * FROM t WHERE n = '{n}'\")\n"
                                 "def t(x):\n    q = 'SELECT * FROM t WHERE id = ' + x\n    cur.execute(q)\n",
                 "b.js": "db.query(`SELECT * FROM t WHERE id = ${req.params.id}`);\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "WEB008")), ["HIGH", "HIGH", "MEDIUM"])
        ok = run({"a.py": "db.execute('SELECT * FROM t WHERE n = ?', (n,))\ncur.execute(f'VACUUM {name}')\n",
                  "b.js": "db.query('SELECT * FROM t WHERE id = $1', [id]);\n"})
        self.assertEqual(hits(ok, "WEB008"), [])

    def test_web009_command(self):
        r = run({"a.py": "os.system('ls ' + d)\nsubprocess.run(f'tar {x}', shell=True)\n",
                 "b.js": "const { exec } = require('child_process');\nexec(`ls ${dir}`);\n"})
        self.assertEqual(len(hits(r, "WEB009")), 3)
        ok = run({"a.py": "os.system('ls')\nsubprocess.run(['tar', x])\nsubprocess.run('make', shell=True)\n"})
        self.assertEqual(hits(ok, "WEB009"), [])

    def test_web010_code(self):
        r = run({"a.py": ROUTE + "@app.route('/c')\ndef c():\n    return eval(request.args['e'])\nexec(code_str)\n",
                 "b.js": "eval(userCode);\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "WEB010")), ["HIGH", "HIGH", "MEDIUM"])
        self.assertEqual(hits(run({"a.py": "eval('1+1')\n"}), "WEB010"), [])

    def test_web011_xss_ssti(self):
        r = run({"a.py": "render_template_string(tpl)\nMarkup(comment)\nenv = Environment(autoescape=False)\n",
                 "b.js": "el.innerHTML = data.comment;\nfunction C(){ return <div dangerouslySetInnerHTML={{__html: html}} /> }\n"})
        self.assertEqual(len(hits(r, "WEB011")), 5)
        ok = run({"a.py": "render_template('x.html', name=n)\nMarkup('<b>hi</b>')\n",
                  "b.js": "el.textContent = data.comment;\nel.innerHTML = DOMPurify.sanitize(html);\nel.innerHTML = '';\n"})
        self.assertEqual(hits(ok, "WEB011"), [])


class Authentication(unittest.TestCase):  # A07
    def test_web012(self):
        r = run({"a.py": "jwt.decode(t, k, options={'verify_signature': False})\njwt.decode(t, k, algorithms=['none'])\n"
                         "jwt.decode(t, k)\nresp.set_cookie('s', v, secure=False)\nSESSION_COOKIE_HTTPONLY = False\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "WEB012")), ["HIGH", "HIGH", "MEDIUM", "MEDIUM", "MEDIUM"])
        ok = run({"a.py": "jwt.decode(t, k, algorithms=['RS256'])\nresp.set_cookie('s', v, secure=True, httponly=True)\n"
                          "SESSION_COOKIE_SECURE = True\n"})
        self.assertEqual(hits(ok, "WEB012"), [])

    def test_web018_rate_limits(self):
        r = run({"a.py": ROUTE + "@app.post('/login')\ndef login():\n    pass\n"
                                 "@app.post('/chat')\n@login_required\ndef chat():\n"
                                 "    return client.chat.completions.create(model='m', messages=[], max_tokens=5, timeout=5)\n"})
        self.assertEqual(len(hits(r, "WEB018")), 2)
        ok = run({"a.py": ROUTE + "limiter = Limiter(app, default_limits=['10/minute'])\n@app.post('/login')\ndef login():\n    pass\n"})
        self.assertEqual(hits(ok, "WEB018"), [])
        ok2 = run({"a.py": ROUTE + "@app.post('/login')\n@limiter.limit('5/minute')\ndef login():\n    pass\n"})
        self.assertEqual(hits(ok2, "WEB018"), [])


class Integrity(unittest.TestCase):  # A08
    def test_web013(self):
        r = run({"a.py": "pickle.loads(b)\nyaml.load(f)\ntorch.load('m.pt')\njoblib.load('m.pkl')\nnp.load(p, allow_pickle=True)\n",
                 "b.js": "const s = require('node-serialize'); s.unserialize(x);\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "WEB013")), ["HIGH"] * 4 + ["MEDIUM"] * 2)
        ok = run({"a.py": "yaml.load(f, Loader=yaml.SafeLoader)\nyaml.safe_load(f)\ntorch.load('m.pt', weights_only=True)\njson.loads(b)\n"})
        self.assertEqual(hits(ok, "WEB013"), [])

    def test_web014(self):
        r = run({"a.py": "AutoModel.from_pretrained('org/m', trust_remote_code=True)\n",
                 "Dockerfile": "FROM alpine\nRUN curl -fsSL https://x.sh/i | bash\n",
                 "install.sh": "wget -qO- https://x.sh/i | sudo sh\n",
                 ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v5\n  - uses: acme/deploy@main\n"
                                             "  - uses: acme/lint@v2\n  - uses: acme/ok@" + "a" * 40 + "\n"})
        got = sorted(f["severity"] for f in hits(r, "WEB014"))
        self.assertEqual(got, ["HIGH", "HIGH", "HIGH", "LOW", "MEDIUM", "MEDIUM"])  # +from_pretrained without revision
        ok = run({"a.py": "AutoModel.from_pretrained('org/m', revision='" + "b" * 40 + "')\nAutoModel.from_pretrained('./local')\n",
                  "Dockerfile": "FROM alpine\nRUN curl -fsSLo i.sh https://x.sh/i && sha256sum -c i.sha && sh i.sh\n"})
        self.assertEqual(hits(ok, "WEB014"), [])


class LoggingAndErrors(unittest.TestCase):  # A09, A10
    def test_web015(self):
        r = run({"a.py": "log.info('user %s pw %s', user, password)\nlogger.error(f'token={api_token}')\nprint(patient['ssn'])\n",
                 "b.js": "console.log('pw', password);\n"})
        self.assertEqual(len(hits(r, "WEB015")), 4)
        self.assertEqual(hits(run({"a.py": "log.info('user %s logged in', user_id)\nlog.info('%s', redact(password))\n"}),
                              "WEB015"), [])

    def test_web016(self):
        r = run({"a.py": "def check_token(t):\n    try:\n        return verify(t)\n    except Exception:\n        return True\n"
                         "try:\n    x()\nexcept:\n    pass\n",
                 "b.js": "try { a(); } catch (e) {}\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "WEB016")), ["HIGH", "LOW", "LOW"])
        ok = run({"a.py": "def check_token(t):\n    try:\n        return verify(t)\n    except Exception:\n        log.warning('bad')\n"
                          "        return False\ntry:\n    x()\nexcept KeyError:\n    pass\n"})
        self.assertEqual(hits(ok, "WEB016"), [])


class SupplyChain(unittest.TestCase):  # A03
    def test_web017(self):
        r = run({"requirements.txt": "flask\nrequests>=2\nnumpy==2.1.0\n",
                 "package.json": {"dependencies": {"left-pad": "*", "lodash": "^4.17.21"}}})
        self.assertEqual(sorted((f["file"], f["severity"]) for f in hits(r, "WEB017")),
                         [("package.json", "MEDIUM"), ("requirements.txt", "LOW")])
        ok = run({"requirements.txt": "flask\n", "poetry.lock": '[[package]]\nname = "flask"\nversion = "3.1.2"\n'})
        self.assertEqual(hits(ok, "WEB017"), [])


class LlmRules(unittest.TestCase):
    CALL = "    r = client.messages.create(model='claude-sonnet-4-5-20250929', max_tokens=9, messages=[], temperature=0, timeout=5)\n"

    def test_ai015_output_to_sinks(self):
        r = run({"a.py": "def f():\n    try:\n" + "    " + self.CALL + "    except Exception:\n        return\n"
                         "    out = r.content[0].text\n    subprocess.run(out, shell=True)\n    cur.execute(out)\n"
                         "    open(out).read()\n    render_template_string(out)\n",
                 "b.ts": "import OpenAI from 'openai';\nel.innerHTML = completion.choices[0].message.content;\n"})
        self.assertEqual(len(hits(r, "AI015", "HIGH")), 5)
        self.assertEqual(hits(r, "WEB009"), [])  # reported once, as AI015

    def test_ai015_data_use_is_clean(self):
        r = run({"a.py": "def f():\n    try:\n" + "    " + self.CALL + "    except Exception:\n        return\n"
                         "    out = Answer.model_validate_json(r.content[0].text)\n    return out.text\n",
                 "b.ts": "import OpenAI from 'openai';\nel.textContent = completion.choices[0].message.content;\n"})
        self.assertEqual(hits(r, "AI015"), [])

    def test_ai016_vector_store(self):
        r = run({"a.py": ROUTE + "docs = vectorstore.similarity_search(q)\nret = vectorstore.as_retriever()\n"
                                 "@app.post('/ingest')\n@login_required\ndef ingest():\n    vectorstore.add_texts(request.json['texts'])\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "AI016")), ["LOW", "LOW", "MEDIUM"])
        ok = run({"a.py": "docs = vectorstore.similarity_search(q, filter={'tenant': t})\n"
                          "ret = vectorstore.as_retriever(search_kwargs={'filter': {'tenant': t}})\n"
                          "index.query(vector=v, namespace=t)\n"})
        self.assertEqual(hits(ok, "AI016"), [])

    def test_ai017_output_cap(self):
        r = run({"a.py": "def f():\n    try:\n        client.chat.completions.create(model='gpt-4o-2024-08-06', messages=[], temperature=0, timeout=5)\n"
                         "        client.chat.completions.create(model='gpt-4o-2024-08-06', messages=[], temperature=0, timeout=5, max_tokens=100)\n"
                         "        " + self.CALL.strip() + "\n"
                         "        client.models.generate_content(model='gemini-2.5-flash', contents='x', timeout=5, config={'max_output_tokens': 50, 'temperature': 0})\n"
                         "    except Exception:\n        pass\n"})
        self.assertEqual([f["line"] for f in hits(r, "AI017")], [3])

    def test_ai018_hidden_context(self):
        r = run({"a.py": ROUTE + "SYSTEM_PROMPT = 'x'\n@app.post('/chat')\n@login_required\n@limiter.limit('1/s')\ndef chat():\n"
                                 "    return jsonify(answer=a, system_prompt=SYSTEM_PROMPT)\n"
                                 "def g(messages):\n    log.debug('sent %s', messages)\n"})
        self.assertEqual(sorted(f["severity"] for f in hits(r, "AI018")), ["LOW", "MEDIUM"])
        ok = run({"a.py": ROUTE + "@app.post('/chat')\n@login_required\n@limiter.limit('1/s')\ndef chat():\n    return jsonify(answer=a)\n"})
        self.assertEqual(hits(ok, "AI018"), [])

    def test_tests_are_skipped(self):
        self.assertEqual(hits(run({"tests/test_a.py": "os.system('ls ' + d)\npickle.loads(b)\n"}), "WEB009"), [])
        self.assertTrue(hits(run({"tests/test_a.py": "os.system('ls ' + d)\n"}, include_tests=True), "WEB009"))


class Report(unittest.TestCase):
    def test_every_rule_maps_to_owasp(self):
        mapped = {r for _, _, cats in owasp.STANDARDS for _, _, rs, _, _ in cats for r in rs} - {"TRIVY"}
        unmapped = set(aiaudit.RULES) - mapped
        self.assertEqual(unmapped, set(), "every rule belongs to at least one OWASP category")
        self.assertLessEqual(mapped, set(aiaudit.RULES))
        for _, _, cats in owasp.STANDARDS:
            self.assertEqual(len(cats), 10)
            for cid, name, rs, coverage, manual in cats:
                self.assertTrue(rs, cid)
                self.assertIn(coverage, ("automated", "partial"))
                self.assertTrue(manual, cid)  # static analysis never proves a category: always list manual checks

    def test_official_category_ids(self):
        ids = [cid for _, _, cats in owasp.STANDARDS for cid, *_ in cats]
        self.assertEqual(ids[:10], [f"A{i:02d}:2025" for i in range(1, 11)])
        self.assertEqual(ids[10:], [f"LLM{i:02d}:2026" for i in range(1, 11)])
        names = {cid: n for _, _, cats in owasp.STANDARDS for cid, n, *_ in cats}
        self.assertEqual(names["A03:2025"], "Software Supply Chain Failures")
        self.assertEqual(names["A10:2025"], "Mishandling of Exceptional Conditions")
        self.assertEqual(names["LLM03:2026"], "Excessive Agency")
        self.assertEqual(names["LLM08:2026"], "Hidden Context Exposure")
        self.assertEqual(names["LLM10:2026"], "Improper Output Handling")

    def test_statuses_and_container(self):
        res = {"fail_on": "HIGH", "findings": [
            {"rule": "WEB008", "severity": "HIGH", "file": "a.py", "line": 1, "message": "sql"},
            {"rule": "WEB016", "severity": "LOW", "file": "a.py", "line": 2, "message": "except"}]}
        rep = owasp.build(res, container="blocked")
        st = {c["id"]: c["status"] for s in rep["standards"] for c in s["categories"]}
        self.assertEqual(st["A05:2025"], "fail")
        self.assertEqual(st["A10:2025"], "warn")
        self.assertEqual(st["A03:2025"], "fail")   # from the container scan
        self.assertEqual(st["LLM04:2026"], "fail")
        self.assertEqual(st["A01:2025"], "pass")
        self.assertEqual(set(rep["failing"]), {"A05:2025", "A03:2025", "LLM04:2026", "LLM10:2026"} - {"LLM10:2026"})
        self.assertEqual(owasp.build(res, container="pass")["standards"][0]["categories"][2]["status"], "pass")

    def test_findings_carry_owasp_tags(self):
        r = run({"a.py": "pickle.loads(b)\n"})
        self.assertEqual(hits(r, "WEB013")[0]["owasp"], ["A08:2025", "LLM05:2026"])
        sarif = aiaudit.to_sarif(r)
        self.assertIn("OWASP-A08:2025", sarif["runs"][0]["results"][0]["properties"]["tags"])

    def test_markdown_and_html(self):
        r = run({"a.py": "pickle.loads(b)\n"})
        md = owasp.to_markdown(r["owasp"])
        self.assertIn("A08:2025", md)
        self.assertIn("Manual checks", md)
        page = owasp.to_html(r["owasp"])
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("LLM10:2026", page)
        evil = run({"a.py": "SECRET_KEY = '<script>alert(1)</script>x'\n"})
        self.assertNotIn("<script>alert", owasp.to_html(evil["owasp"]))


class Functional(unittest.TestCase):
    def audit(self, path, out, *extra):
        p = subprocess.run([sys.executable, str(HERE / "aiaudit.py"), str(path), "--offline", "--json",
                            "--out", str(out), *extra], capture_output=True, text=True, timeout=120)
        return p, json.loads(p.stdout)

    def test_vulnerable_fixtures_fail_all_20_categories_and_fire_every_rule(self):
        with tempfile.TemporaryDirectory() as t:
            fired, worst = set(), {}
            for i, path in enumerate((VULN, VULN_WEB)):
                p, r = self.audit(path, Path(t) / str(i))
                self.assertEqual(p.returncode, 1)
                fired |= {f["rule"] for f in r["findings"]}
                for s in r["owasp"]["standards"]:
                    for c in s["categories"]:
                        if c["status"] != "pass":
                            worst[c["id"]] = c["status"]
                for name in ("owasp-report.md", "owasp-report.html", "owasp-report.json"):
                    self.assertTrue((Path(t) / str(i) / name).exists(), name)
            mcp = {r for r in aiaudit.RULES if r.startswith("MCP")}  # test_mcp.py, on examples/vulnerable-mcp
            self.assertEqual(set(aiaudit.RULES) - fired - mcp, {"AI006", "AI010"})  # diff-only rules: test_aiaudit
            self.assertEqual(len(worst), 20, f"categories never hit: "
                             f"{sorted(set(c for _, _, cs in owasp.STANDARDS for c, *_ in cs) - set(worst))}")

    def test_clean_fixtures_pass_all_20_categories(self):
        with tempfile.TemporaryDirectory() as t:
            for i, path in enumerate((CLEAN, CLEAN_WEB)):
                p, r = self.audit(path, Path(t) / str(i))
                self.assertEqual(p.returncode, 0, [f["message"] for f in r["findings"]])
                self.assertEqual(r["findings"], [])
                self.assertEqual(r["owasp"]["status"], "pass")
                self.assertEqual(sum(len(s["pass"]) for s in r["owasp"]["standards"]), 20)

    def test_text_output_and_container_status(self):
        with tempfile.TemporaryDirectory() as t:
            p = subprocess.run([sys.executable, str(HERE / "redredoak.py"), "--no-banner", "ai-audit", str(CLEAN_WEB),
                                "--offline", "--out", t, "--container-status", "blocked"],
                               capture_output=True, text=True, timeout=120)
            self.assertIn("OWASP report: FAIL (failing: A03:2025, LLM04:2026)", p.stdout)
            self.assertIn("owasp-report.html", p.stdout)
            self.assertEqual(p.returncode, 0)  # the container result is reported, not double-gated

    def test_action_step_outputs(self):
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "out"
            out.touch()
            env = {**os.environ, "GITHUB_OUTPUT": str(out), "REPORTS": str(Path(t) / "rep"), "OSV": "false",
                   "SUMMARY": "true", "GITHUB_STEP_SUMMARY": str(Path(t) / "sum.md"), "AUDIT_PATH": str(VULN_WEB),
                   "CONTAINER_STATUS": "pass"}
            env.pop("GITHUB_EVENT_PATH", None)
            p = subprocess.run(["bash", str(HERE / "ai_audit_step.sh")], capture_output=True, text=True, env=env, timeout=120)
            o = dict(l.split("=", 1) for l in out.read_text().splitlines())
            self.assertEqual(o["owasp-status"], "fail")
            self.assertIn("A05:2025", o["owasp-failing"].split(","))
            for k in ("owasp-report", "owasp-html", "owasp-json"):
                self.assertTrue(Path(o[k]).exists(), k)
            summary = (Path(t) / "sum.md").read_text(encoding="utf-8")
            self.assertIn("AI audit: BLOCKED", summary)
            self.assertIn("OWASP report: FAIL", summary)  # the secondary report, in the job summary
            self.assertIn("OWASP Top 10:2025: fail", p.stdout)


class PrComment(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.dir = Path(self.t.name)
        r = run({"a.py": "pickle.loads(b)\n"})
        aiaudit.write_reports(r, self.dir)
        ev = self.dir / "event.json"
        ev.write_text(json.dumps({"pull_request": {"number": 7}}))
        self.env = {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "me/repo", "GITHUB_EVENT_PATH": str(ev)}

    def tearDown(self):
        self.t.cleanup()

    def fake(self, existing):
        calls = []

        def call(method, url, token, payload=None):
            calls.append((method, url, payload))
            if method == "GET":
                return existing
            return {"id": 99}
        return calls, call

    def test_posts_then_updates(self):
        calls, call = self.fake([{"id": 1, "body": "unrelated"}])
        self.assertEqual(pr_comment.post(self.dir, self.env, call), "posted comment 99 on #7")
        self.assertEqual(calls[-1][0], "POST")
        self.assertIn(pr_comment.MARKER, calls[-1][2]["body"])
        self.assertIn("A08:2025", calls[-1][2]["body"])
        calls, call = self.fake([{"id": 5, "body": pr_comment.MARKER + " old"}])
        self.assertEqual(pr_comment.post(self.dir, self.env, call), "updated comment 5 on #7")
        self.assertEqual(calls[-1][:2], ("PATCH", "https://api.github.com/repos/me/repo/issues/comments/5"))

    def test_skips_outside_pull_requests(self):
        _, call = self.fake([])
        self.assertTrue(pr_comment.post(self.dir, {}, call).startswith("skipped"))
        (self.dir / "event.json").write_text(json.dumps({"ref": "refs/heads/main"}))
        self.assertEqual(pr_comment.post(self.dir, self.env, call), "skipped: not a pull request event")

    def test_long_reports_are_cut(self):
        (self.dir / "owasp-report.md").write_text("x" * 100000)
        self.assertLess(len(pr_comment.body(self.dir)), 65536)


if __name__ == "__main__":
    unittest.main(verbosity=1)

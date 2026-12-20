"""Application-security rules for `ai-audit`: the OWASP Top 10:2025 checks (WEB001-WEB018) and
the LLM-specific checks the OWASP Top 10 for LLM Applications 2026 adds (AI015-AI018).

Called by aiaudit.Auditor for every file: check_python() gets an aiaudit.PyFile (syntax tree,
scopes, taint tracking), check_js() / check_text() get the raw text. Every rule here is static
and heuristic: it finds the common shapes of each weakness, not all of them. Standard library only.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

# id: (category, name, title, how to fix)
RULES: dict[str, tuple[str, str, str, str]] = {
    "WEB001": ("security", "broken-access-control",
               "State-changing route with no authentication or authorization check",
               "Require an authenticated user and check their permission on every route that changes "
               "data (login_required, Depends(get_current_user), permission_classes, a policy check)."),
    "WEB002": ("security", "path-traversal",
               "Request data used as a file path",
               "Never build file paths from request data; map IDs to known files, or use "
               "secure_filename()/safe_join() and check the resolved path stays inside the base folder."),
    "WEB003": ("security", "ssrf",
               "Request data used as the URL of an outbound request (server-side request forgery)",
               "Validate outbound URLs against an allowlist of hosts and schemes, and block private, "
               "loopback and metadata addresses (169.254.169.254)."),
    "WEB004": ("security", "security-misconfiguration",
               "Debug mode, wildcard hosts or a permissive CORS policy",
               "Turn debug off outside development, list allowed hosts explicitly, and never combine a "
               "wildcard CORS origin with credentials."),
    "WEB005": ("security", "weak-cryptography",
               "Weak hash, cipher or random number source for a security purpose",
               "Use bcrypt/scrypt/argon2 for passwords, SHA-256+ for integrity, AES-GCM for encryption, "
               "and the secrets module (crypto.randomBytes in Node) for tokens."),
    "WEB006": ("security", "tls-verification-disabled",
               "TLS certificate verification turned off",
               "Keep certificate verification on; point the client at the right CA bundle instead "
               "(verify='/path/ca.pem', NODE_EXTRA_CA_CERTS)."),
    "WEB007": ("security", "hardcoded-secret",
               "Secret, password or key hard-coded in source or config",
               "Load secrets from the environment or a secret manager at runtime; rotate any value that "
               "was committed."),
    "WEB008": ("security", "sql-injection",
               "SQL built from strings instead of bound parameters",
               "Use parameterized queries (cursor.execute(sql, params), SQLAlchemy bound parameters, ORM "
               "filters); never format values into SQL text."),
    "WEB009": ("security", "command-injection",
               "Shell command built from variable data",
               "Call subprocess with an argument list and shell=False; never pass request data to a shell."),
    "WEB010": ("security", "code-injection",
               "eval/exec of non-literal data",
               "Remove eval/exec; parse data with json or ast.literal_eval and dispatch on an allowlist."),
    "WEB011": ("security", "xss-template-injection",
               "Untrusted data rendered as HTML or as a template",
               "Let the template engine escape values (autoescape on), never render user input as a "
               "template, and sanitize HTML (DOMPurify / bleach) before inserting it."),
    "WEB012": ("security", "authentication-weakness",
               "JWT signature checks off, 'none' algorithm, or insecure session cookies",
               "Always verify token signatures with an explicit algorithm list, and set session cookies "
               "Secure, HttpOnly and SameSite."),
    "WEB013": ("security", "unsafe-deserialization",
               "Deserializing data or model files in a way that can run code",
               "Use json or safe loaders (yaml.safe_load, torch.load(weights_only=True), safetensors) and "
               "only load files from trusted, checksummed sources."),
    "WEB014": ("security", "untrusted-code-fetch",
               "Remote code run without integrity checks (curl | sh, trust_remote_code, unpinned models or actions)",
               "Pin downloads and models to a commit or digest and verify checksums; pin third-party "
               "GitHub Actions to a full commit SHA; avoid trust_remote_code."),
    "WEB015": ("security", "sensitive-data-in-logs",
               "Secrets or personal data written to logs",
               "Log identifiers, not secrets or personal data; redact before logging."),
    "WEB016": ("reliability", "exception-handling",
               "Exception swallowed silently, or an error path that fails open",
               "Catch specific exceptions, log them, and fail closed: an error in a security check must "
               "deny, not allow."),
    "WEB017": ("supply-chain", "unpinned-dependency",
               "Dependency with no pinned version and no lockfile",
               "Pin exact versions (==, exact npm versions) or commit a lockfile, and update deliberately."),
    "WEB018": ("security", "missing-rate-limit",
               "Login or model-backed endpoint with no rate limiting",
               "Rate-limit authentication and model-backed endpoints per user and per IP (flask-limiter, "
               "slowapi, express-rate-limit, an API gateway)."),
    "AI015": ("security", "improper-output-handling",
              "Model output passed to a shell, SQL, HTML, file path or URL",
              "Treat model output as untrusted input: validate it against a schema and an allowlist, "
              "use parameterized APIs, and never run it as code or commands."),
    "AI016": ("security", "vector-store-access",
              "Vector store queried with no tenant/permission filter, or fed untrusted content unchecked",
              "Filter every retrieval by tenant and the caller's permissions (filter=/where=/namespace=), "
              "and validate and tag the source of content before it is embedded."),
    "AI017": ("cost", "unbounded-output",
              "Model call with no cap on output tokens",
              "Set max_tokens / max_output_tokens on every call, sized to the task."),
    "AI018": ("security", "hidden-context-exposure",
              "System prompt, conversation or retrieved context returned to the client or written to logs",
              "Return only the model's answer; keep system prompts, retrieved documents, tool results and "
              "agent memory server-side and out of logs."),
}

import aiaudit as A  # noqa: E402  (after RULES: aiaudit imports this module back)

SECRET_NAME_RE = re.compile(r"(^|_)(password|passwd|pwd|secret|api_?key|apikey|token|access_?key|"
                            r"private_?key|client_?secret|auth_?token|secret_?key|signing_?key|"
                            r"credentials?)($|_)", re.I)
NOT_SECRET_VALUE = re.compile(r"((?-i:^[A-Z0-9_]+$)|\s|^\$|^\{|^<|^https?://[^@]*$|^/|change.?me|example|"
                              r"placeholder|your[_-]|xxxx|dummy|test|redacted|\*\*\*|^env:|\.\.\.)", re.I)
SQL_RE = re.compile(r"\b(SELECT\s.+\sFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|"
                    r"DROP\s+TABLE|WHERE\s+\w+\s*(=|LIKE|IN))", re.I | re.S)
# a lookup in a constant mapping (FILES.get(file_id)) is the allowlist pattern, not a path from the user
CONST_LOOKUP = r"|(?-i:^[A-Z][A-Z0-9_]*\.get$)"
PATH_SANITIZER = re.compile(r"(secure_filename|basename|safe_join|safe_path|resolve_inside|"
                            r"is_relative_to|sanitiz)" + CONST_LOOKUP, re.I)
URL_SANITIZER = re.compile(r"(allow|validate_url|is_safe_url|safe_url|check_url|is_allowed|"
                           r"url_has_allowed_host)" + CONST_LOOKUP, re.I)
AUTH_RE = re.compile(r"(login_required|auth|jwt_required|permission|requires_|roles?_required|"
                     r"authenticated|protected|current_user|admin_required|verify_token|"
                     r"check_access|authorize|is_staff|is_superuser|abort\(\s*40[13])", re.I)
RATE_RE = re.compile(r"(limit|throttl|rate)", re.I)
LOGIN_PATH_RE = re.compile(r"(login|signin|sign-in|logon|token|auth|password|reset|otp|verify|mfa|2fa)", re.I)
HIDDEN_CTX_RE = re.compile(r"(system_?prompt|^system$|system_?message|instructions?$|messages$|"
                           r"conversation|history|retrieved|context_docs|memory|scratchpad)", re.I)
VECTOR_RECV_RE = re.compile(r"(vector|store|index|collection|retriever|pinecone|chroma|qdrant|"
                            r"weaviate|milvus|faiss|pgvector|db)s?$", re.I)
VECTOR_QUERY = {"similarity_search", "similarity_search_with_score", "similarity_search_by_vector",
                "max_marginal_relevance_search", "asimilarity_search", "query", "search"}
VECTOR_FILTER_KW = {"filter", "where", "namespace", "filters", "metadata_filter", "tenant",
                    "partition_name", "expr", "pre_filter", "where_document", "user_id"}
VECTOR_WRITE = {"add_documents", "add_texts", "upsert", "add", "aadd_documents", "from_documents",
                "from_texts"}
OUTPUT_CAP_KW = {"max_tokens", "max_output_tokens", "max_completion_tokens", "num_predict",
                 "maxOutputTokens", "max_new_tokens", "maxTokens"}


def _kw(c: ast.Call, *names):
    for k in c.keywords:
        if k.arg in names:
            return k.value
    return None


def _const(e) -> bool:
    return isinstance(e, ast.Constant)


def _is_true(e) -> bool:
    return isinstance(e, ast.Constant) and e.value is True


def _is_false(e) -> bool:
    return isinstance(e, ast.Constant) and e.value in (False, 0, "0", "false", "False")


def _first_arg(c: ast.Call, *kw):
    return c.args[0] if c.args else _kw(c, *kw)


def _built_string(pf: A.PyFile, e, scope, depth=0):
    """The string-building expression behind `e` (f-string, +, %, .format), resolving names."""
    if isinstance(e, ast.JoinedStr) and any(isinstance(v, ast.FormattedValue) for v in e.values):
        return e
    if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Mod)) and not (
            _const(e.left) and _const(e.right)):
        return e
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr in ("format", "format_map"):
        return e
    if isinstance(e, ast.Name) and depth < 3:
        vals, s, _ = scope.lookup(e.id)
        for v in vals:
            r = _built_string(pf, v, s or scope, depth + 1)
            if r is not None:
                return r
    return None


FILE_OBJECT_RE = re.compile(r"^((io|tempfile)\.)?(BytesIO|StringIO|open|TemporaryFile|"
                            r"SpooledTemporaryFile|NamedTemporaryFile)$")


def _file_object(e, scope, depth=0) -> bool:
    """`e` is an in-memory or already-opened file object (BytesIO(...), open(...)), resolving names."""
    if isinstance(e, ast.Call):
        return bool(FILE_OBJECT_RE.search(A._clean(A.dotted(e.func))))
    if isinstance(e, ast.Name) and depth < 3:
        vals, s, _ = scope.lookup(e.id)
        return bool(vals) and all(_file_object(v, s or scope, depth + 1) for v in vals)
    return False


def _llm(pf: A.PyFile, e, scope) -> bool:
    return bool(pf._llm_derived(e, scope))


# --------------------------------------------------------------------------- Python

def check_python(pf: A.PyFile) -> None:
    a = pf.a
    tests = pf.is_test and not a.cfg["include_tests"]
    if tests:
        return
    text = pf.text
    global_auth = bool(re.search(r"before_request|before_app_request|middleware|"
                                 r"login_manager\.request_loader|app\.use\(\s*auth", text)) and \
        bool(AUTH_RE.search(text))
    global_limit = bool(re.search(r"(Limiter\(|default_limits|SlowAPIMiddleware|RateLimit|throttle_classes)", text))

    for scope in pf.scopes:
        fn = scope.node
        info = A.route_info(fn)
        if info:
            _check_route(pf, scope, info, global_auth, global_limit)
        for n in scope.nodes:
            if isinstance(n, ast.Call):
                _check_call(pf, n, scope)
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                _check_assign(pf, n, scope)
            elif isinstance(n, ast.ExceptHandler):
                _check_except(pf, n, scope)
            elif isinstance(n, ast.Return) and info and n.value is not None:
                _check_return_context(pf, n, scope)
    for c, scope in pf.calls:
        if not pf.has_star_kwargs(c) and _kw(c, *OUTPUT_CAP_KW) is None and not _cap_in_config(c):
            name = A._clean(A.dotted(c.func))
            if not re.search(r"messages\.(create|stream)$", name):  # Anthropic requires max_tokens
                a.add("AI017", pf.rel, c.lineno, "model call with no output-token cap", "LOW")


def _cap_in_config(c: ast.Call) -> bool:
    for k in c.keywords:
        if k.arg in ("config", "generation_config", "options") and isinstance(k.value, (ast.Call, ast.Dict)):
            names = [kk.arg for kk in k.value.keywords] if isinstance(k.value, ast.Call) else \
                [x.value for x in k.value.keys if isinstance(x, ast.Constant)]
            if set(names) & OUTPUT_CAP_KW:
                return True
    return False


def _check_route(pf, scope, info, global_auth, global_limit):
    a, fn = pf.a, scope.node
    if info.get("decorator") == "api_view":
        routed = a.django_url_names()
        if routed is not None and fn.name not in routed:
            return  # Django REST view that no urls.py points to: not reachable, so not an endpoint
    body = "\n".join(ast.unparse(b) for b in fn.body)  # code only: comments don't count as checks
    decorators = " ".join(A.dotted(d.func if isinstance(d, ast.Call) else d) for d in fn.decorator_list)
    defaults = " ".join(ast.get_source_segment(pf.text, d) or "" for d in fn.args.defaults + fn.args.kw_defaults if d)
    mutating = set(info["methods"]) & {"POST", "PUT", "PATCH", "DELETE"}
    authed = global_auth or AUTH_RE.search(decorators) or AUTH_RE.search(defaults) or \
        AUTH_RE.search(body)
    public = re.search(r"(login|signin|sign-in|signup|sign-up|register|logout|webhook|health|status|"
                       r"password[/_-]?reset|forgot)", info["path"] or fn.name, re.I)
    if mutating and not authed and not public:
        a.add("WEB001", pf.rel, fn.lineno, f"{'/'.join(sorted(mutating))} {info['path'] or fn.name} changes "
              "state with no authentication or authorization check", "MEDIUM")
    calls_llm = any(isinstance(x, ast.Call) and pf.is_llm_call(x) for x in ast.walk(fn))
    login = bool(LOGIN_PATH_RE.search(info["path"] or fn.name))
    if (login or calls_llm) and not global_limit and not RATE_RE.search(decorators):
        what = "login/token endpoint" if login else "model-backed endpoint"
        a.add("WEB018", pf.rel, fn.lineno, f"{what} {info['path'] or fn.name} has no rate limiting", "LOW")


def _check_call(pf: A.PyFile, c: ast.Call, scope) -> None:
    a, rel = pf.a, pf.rel
    name = A._clean(A.dotted(c.func))
    attr = c.func.attr if isinstance(c.func, ast.Attribute) else name
    arg0 = _first_arg(c)

    # ---- output of a model into a dangerous sink (AI015); eval/exec stay with AI008
    sink = None
    if re.fullmatch(r"(os\.system|os\.popen|subprocess\.\w+|commands\.getoutput)", name):
        sink = "a shell command"
    elif attr in ("execute", "executemany", "executescript", "raw") or name in ("text", "sqlalchemy.text"):
        sink = "a SQL statement"
    elif name in ("render_template_string", "Markup", "markupsafe.Markup", "mark_safe", "flask.render_template_string"):
        sink = "HTML/a template"
    elif name in ("open", "io.open", "os.remove", "os.unlink", "shutil.rmtree", "shutil.copy", "shutil.move"):
        sink = "a file path"
    elif re.fullmatch(r"(requests|httpx)\.(get|post|put|delete|patch|request)|urllib\.request\.urlopen|urlopen", name):
        sink = "an outbound URL"
    elif name in ("importlib.import_module", "__import__", "getattr", "setattr"):
        sink = "a dynamic import/attribute lookup"
    if sink and arg0 is not None and _llm(pf, arg0, scope):
        a.add("AI015", rel, c.lineno, f"model output flows into {sink}", "HIGH")
        sink = "reported"

    # ---- WEB002 path traversal
    if name in ("open", "io.open", "send_file", "flask.send_file", "os.remove", "os.unlink", "shutil.rmtree",
                "Path", "pathlib.Path", "FileResponse", "os.path.join") and arg0 is not None and sink != "reported":
        target = c.args[-1] if name == "os.path.join" and c.args else arg0
        if name == "FileResponse" and _file_object(target, scope):
            pass  # Django's FileResponse(BytesIO(...)): a file object, no path (open() is checked itself)
        elif pf.tainted(target, scope, mode="web", sanitizer=PATH_SANITIZER):
            a.add("WEB002", rel, c.lineno, f"request data reaches {name}() as a file path", "HIGH")

    # ---- WEB003 SSRF
    if re.fullmatch(r"(requests|httpx|session|client|s)\.(get|post|put|delete|patch|head|request)|"
                    r"urllib\.request\.urlopen|urlopen|aiohttp\.\w+\.get", name) and sink != "reported":
        url = _kw(c, "url") or (c.args[1] if name.endswith(".request") and len(c.args) > 1 else arg0)
        if url is not None and pf.tainted(url, scope, mode="web", sanitizer=URL_SANITIZER):
            a.add("WEB003", rel, c.lineno, f"request data chooses the URL of {name}()", "HIGH")

    # ---- WEB004 misconfiguration
    if attr == "run" and _is_true(_kw(c, "debug")):
        a.add("WEB004", rel, c.lineno, "app runs with debug=True (interactive debugger / stack traces)", "MEDIUM")
    if re.search(r"(^|\.)(CORS|CORSMiddleware|add_middleware)$", name):
        origins = _kw(c, "origins", "allow_origins", "resources")
        creds = _kw(c, "supports_credentials", "allow_credentials")
        wildcard = origins is not None and "'*'" in (ast.dump(origins).replace('"', "'")) or \
            (name.endswith("CORS") and origins is None)
        if wildcard and _is_true(creds):
            a.add("WEB004", rel, c.lineno, "CORS allows any origin with credentials", "HIGH")
        elif wildcard and origins is not None:
            a.add("WEB004", rel, c.lineno, "CORS allows any origin", "LOW")

    # ---- WEB005 weak crypto
    if re.fullmatch(r"hashlib\.(md5|sha1)", name) or (name == "hashlib.new" and arg0 is not None and
                                                       isinstance(arg0, ast.Constant) and str(arg0.value).lower() in ("md5", "sha1")):
        if not _is_false(_kw(c, "usedforsecurity")):
            pw = arg0 is not None and any(isinstance(x, ast.Name) and re.search(r"pass|pwd|secret", x.id, re.I)
                                          for x in ast.walk(arg0))
            a.add("WEB005", rel, c.lineno, f"{name.split('.')[-1] if name != 'hashlib.new' else arg0.value} "
                  f"{'used to hash a password' if pw else 'is broken for security use'}", "HIGH" if pw else "MEDIUM")
    if re.search(r"(DES|DES3|ARC4|ARC2|Blowfish|RC4)\.new$", name) or re.search(r"algorithms\.(TripleDES|ARC4|Blowfish)$", name):
        a.add("WEB005", rel, c.lineno, f"{name} is a weak cipher", "MEDIUM")
    if re.search(r"(modes\.ECB|MODE_ECB)", ast.get_source_segment(pf.text, c) or "") and name.endswith(("new", "Cipher")):
        a.add("WEB005", rel, c.lineno, "ECB mode leaks patterns in the plaintext", "MEDIUM")

    # ---- WEB006 TLS verification off
    if _is_false(_kw(c, "verify")) and re.search(r"(requests|httpx|session|client|Client|AsyncClient|s)\b", name):
        a.add("WEB006", rel, c.lineno, f"{name}(verify=False) turns off certificate checks", "HIGH")
    if name in ("ssl._create_unverified_context", "_create_unverified_context"):
        a.add("WEB006", rel, c.lineno, "unverified SSL context", "HIGH")

    # ---- WEB008 SQL injection
    if attr in ("execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query") or \
            name in ("text", "sqlalchemy.text"):
        if arg0 is not None and sink != "reported":
            built = _built_string(pf, arg0, scope)
            if built is not None and SQL_RE.search(pf.text_of(built, scope)):
                hot = pf.tainted(built, scope, mode="web") or pf.tainted(built, scope)
                a.add("WEB008", rel, c.lineno, "SQL built by string formatting" +
                      (" from request data" if hot else ""), "HIGH" if hot else "MEDIUM")

    # ---- WEB009 command injection
    if name in ("os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput") \
            and arg0 is not None and not _const(arg0) and sink != "reported":
        a.add("WEB009", rel, c.lineno, f"{name}() runs a shell command built from variable data", "HIGH")
    elif re.fullmatch(r"subprocess\.(run|call|check_call|check_output|Popen)", name) and _is_true(_kw(c, "shell")) \
            and arg0 is not None and not _const(arg0) and sink != "reported":
        a.add("WEB009", rel, c.lineno, f"{name}(shell=True) with a command built from variable data", "HIGH")

    # ---- WEB010 code injection (model output is AI008's)
    if name in ("eval", "exec", "compile") and arg0 is not None and not _const(arg0) and not _llm(pf, arg0, scope):
        hot = pf.tainted(arg0, scope, mode="web")
        a.add("WEB010", rel, c.lineno, f"{name}() of {'request data' if hot else 'non-literal data'}",
              "HIGH" if hot else "MEDIUM")

    # ---- WEB011 XSS / SSTI
    if name in ("render_template_string", "flask.render_template_string", "Template", "jinja2.Template") \
            and arg0 is not None and not _const(arg0) and sink != "reported":
        a.add("WEB011", rel, c.lineno, f"{name}() renders a non-literal template (server-side template injection)",
              "HIGH")
    if name in ("Markup", "markupsafe.Markup", "mark_safe", "django.utils.safestring.mark_safe") and \
            arg0 is not None and not _const(arg0) and sink != "reported":
        a.add("WEB011", rel, c.lineno, f"{name}() marks variable data as safe HTML", "MEDIUM")
    if name.endswith("Environment") and _is_false(_kw(c, "autoescape")):
        a.add("WEB011", rel, c.lineno, "Jinja2 Environment(autoescape=False)", "MEDIUM")

    # ---- WEB012 authentication
    if re.search(r"jwt\.decode$", name):
        opts = _kw(c, "options")
        src = ast.get_source_segment(pf.text, c) or ""
        if (opts is not None and re.search(r"verify_signature['\"]\s*:\s*False", src)) or _is_false(_kw(c, "verify")):
            a.add("WEB012", rel, c.lineno, "jwt.decode() without signature verification", "HIGH")
        elif re.search(r"algorithms\s*=\s*\[[^\]]*['\"]none['\"]", src, re.I):
            a.add("WEB012", rel, c.lineno, "jwt.decode() accepts the 'none' algorithm", "HIGH")
        elif _kw(c, "algorithms") is None:
            a.add("WEB012", rel, c.lineno, "jwt.decode() with no explicit algorithms list", "MEDIUM")
    if attr == "set_cookie":
        bad = [k for k in ("secure", "httponly") if _is_false(_kw(c, k))]
        if bad:
            a.add("WEB012", rel, c.lineno, f"cookie set with {', '.join(b + '=False' for b in bad)}", "MEDIUM")

    # ---- WEB013 unsafe deserialization
    if re.fullmatch(r"(c?pickle|dill|cloudpickle|_pickle)\.(load|loads)|marshal\.loads?|shelve\.open|"
                    r"jsonpickle\.decode|pandas\.read_pickle|pd\.read_pickle", name):
        a.add("WEB013", rel, c.lineno, f"{name}() can run code while loading", "HIGH")
    elif name in ("yaml.load", "yaml.load_all") and not re.search(r"Safe", ast.get_source_segment(pf.text, c) or ""):
        a.add("WEB013", rel, c.lineno, "yaml.load() without SafeLoader", "HIGH")
    elif name in ("yaml.unsafe_load", "yaml.full_load"):
        a.add("WEB013", rel, c.lineno, f"{name}() can construct arbitrary objects", "HIGH")
    elif name == "torch.load" and not _is_true(_kw(c, "weights_only")):
        a.add("WEB013", rel, c.lineno, "torch.load() without weights_only=True runs pickled code from the "
              "model file", "HIGH")
    elif name in ("joblib.load", "np.load", "numpy.load") and (name.startswith("joblib") or _is_true(_kw(c, "allow_pickle"))):
        a.add("WEB013", rel, c.lineno, f"{name}() loads pickled data", "MEDIUM")

    # ---- WEB014 untrusted code / models
    if _is_true(_kw(c, "trust_remote_code")):
        a.add("WEB014", rel, c.lineno, "trust_remote_code=True runs Python shipped with the model", "HIGH")
    if attr in ("from_pretrained", "hf_hub_download", "snapshot_download") and _kw(c, "revision") is None:
        src_arg = arg0
        local = isinstance(src_arg, ast.Constant) and str(src_arg.value).startswith((".", "/"))
        if not local:
            a.add("WEB014", rel, c.lineno, f"{attr}() with no pinned revision: the model can change under you",
                  "MEDIUM")

    # ---- WEB015 sensitive data in logs; AI018 hidden context in logs
    if re.search(r"((^|\.)(log|logger|logging|_log|LOG|log_)\.(debug|info|warning|warn|error|critical|exception)$|^print$)", name):
        args = list(c.args) + [k.value for k in c.keywords]
        refs = set()
        for x in args:
            refs |= {r for r in pf.sensitive_refs(x, scope)}
            plain = list(A.walk_skip(x, A._is_redactor))
            refs |= {n.id for n in plain if isinstance(n, ast.Name) and SECRET_NAME_RE.search(n.id)}
            refs |= {n.attr for n in plain if isinstance(n, ast.Attribute) and SECRET_NAME_RE.search(n.attr)}
        if refs:
            a.add("WEB015", rel, c.lineno, f"logs {', '.join(sorted(refs)[:5])}", "MEDIUM")
        ctx = {n.id for x in args for n in ast.walk(x) if isinstance(n, ast.Name) and HIDDEN_CTX_RE.search(n.id)}
        if ctx:
            a.add("AI018", rel, c.lineno, f"logs model context ({', '.join(sorted(ctx)[:4])})", "LOW")

    # ---- AI016 vector stores
    if isinstance(c.func, ast.Attribute):
        recv = A._clean(A.dotted(c.func.value)).split(".")[-1]
        if VECTOR_RECV_RE.search(recv):
            if attr in VECTOR_QUERY and not (set(k.arg for k in c.keywords) & VECTOR_FILTER_KW):
                a.add("AI016", rel, c.lineno, f"{recv}.{attr}() has no tenant/permission filter", "LOW")
            elif attr == "as_retriever":
                sk = _kw(c, "search_kwargs")
                if sk is None or not re.search(r"filter|namespace|where", ast.get_source_segment(pf.text, sk) or ""):
                    a.add("AI016", rel, c.lineno, f"{recv}.as_retriever() has no tenant/permission filter", "LOW")
            elif attr in VECTOR_WRITE and arg0 is not None and pf.tainted(arg0, scope, mode="web"):
                a.add("AI016", rel, c.lineno, f"request data is embedded into {recv} without validation "
                      "(poisoning)", "MEDIUM")


def _check_assign(pf: A.PyFile, n, scope) -> None:
    a, rel = pf.a, pf.rel
    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
    names = []
    for t in targets:
        if isinstance(t, ast.Name):
            names.append(t.id)
        elif isinstance(t, ast.Attribute):
            names.append(t.attr)
        elif isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
            names.append(str(t.slice.value))
    v = n.value
    for name in names:
        up = name.upper()
        if up in ("DEBUG", "FLASK_DEBUG") and _is_true(v):
            a.add("WEB004", rel, n.lineno, f"{name} = True", "MEDIUM")
        if up == "ALLOWED_HOSTS" and isinstance(v, (ast.List, ast.Tuple)) and any(
                isinstance(e, ast.Constant) and e.value == "*" for e in v.elts):
            a.add("WEB004", rel, n.lineno, "ALLOWED_HOSTS accepts any host", "MEDIUM")
        if up in ("SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "CSRF_COOKIE_SECURE",
                  "REMEMBER_COOKIE_SECURE", "WTF_CSRF_ENABLED") and _is_false(v):
            a.add("WEB012", rel, n.lineno, f"{name} = False", "MEDIUM")
        if up in ("VERIFY_SSL", "SSL_VERIFY", "CHECK_HOSTNAME") and _is_false(v):
            a.add("WEB006", rel, n.lineno, f"{name} = False", "HIGH")
        if name == "verify_mode" and A.dotted(v).endswith("CERT_NONE"):
            a.add("WEB006", rel, n.lineno, "ssl verify_mode = CERT_NONE", "HIGH")
        if SECRET_NAME_RE.search(name) and isinstance(v, ast.Constant) and isinstance(v.value, str) \
                and len(v.value) >= 8 and not NOT_SECRET_VALUE.search(v.value) \
                and not A.PROMPT_NAME_RE.search(name):
            a.add("WEB007", rel, n.lineno, f"`{name}` holds a hard-coded secret ({A.mask(v.value)})", "CRITICAL")
            return
        if re.search(r"(token|secret|password|otp|nonce|salt|session|key|code)", name, re.I) and isinstance(v, ast.Call):
            rn = A._clean(A.dotted(v.func))
            if re.fullmatch(r"random\.(random|randint|choice|choices|getrandbits|randrange|sample|uniform)", rn) or \
                    (rn.endswith(".join") and any(isinstance(x, ast.Call) and
                                                  re.fullmatch(r"random\.\w+", A._clean(A.dotted(x.func)))
                                                  for x in ast.walk(v))):
                a.add("WEB005", rel, n.lineno, f"`{name}` comes from the random module, which is predictable; "
                      "use secrets", "MEDIUM")
    # key-shaped string anywhere in code (not prompts: AI003 covers those)
    if not any(A.PROMPT_NAME_RE.search(x) for x in names) and isinstance(v, ast.Constant) and isinstance(v.value, str):
        for off, kind, sev, val in A.secret_hits(v.value):
            if sev == "CRITICAL" and kind != "secret assignment":
                a.add("WEB007", rel, n.lineno + off, f"{kind} ({val}) hard-coded in source", "CRITICAL")


def _check_except(pf: A.PyFile, h: ast.ExceptHandler, scope) -> None:
    broad = h.type is None or (isinstance(h.type, ast.Name) and h.type.id in ("Exception", "BaseException"))
    body = [b for b in h.body if not (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant))]
    fn_name = scope.name
    returns_true = any(isinstance(x, ast.Return) and _is_true(x.value) for b in h.body for x in ast.walk(b))
    if returns_true and re.search(r"(auth|verify|check|valid|allow|permit|is_admin|has_perm|can_)", fn_name, re.I):
        pf.a.add("WEB016", pf.rel, h.lineno, f"`{fn_name}` returns True when it fails (fails open)", "HIGH")
    elif broad and all(isinstance(b, (ast.Pass, ast.Continue)) for b in body):
        pf.a.add("WEB016", pf.rel, h.lineno, f"{'bare except' if h.type is None else 'except ' + h.type.id} "
                 "swallows the error silently", "LOW")


def _check_return_context(pf: A.PyFile, n: ast.Return, scope) -> None:
    names = {x.id for x in ast.walk(n.value) if isinstance(x, ast.Name) and HIDDEN_CTX_RE.search(x.id)}
    names |= {str(k.value) for x in ast.walk(n.value) if isinstance(x, ast.Dict)
              for k in x.keys if isinstance(k, ast.Constant) and HIDDEN_CTX_RE.search(str(k.value))}
    if names:
        pf.a.add("AI018", pf.rel, n.lineno, f"route returns model context to the client "
                 f"({', '.join(sorted(names)[:4])})", "MEDIUM")


# --------------------------------------------------------------------------- JavaScript / TypeScript

def check_js(a, rel: str, text: str) -> None:
    if A.is_test_path(rel) and not a.cfg["include_tests"]:
        return
    lines = text.splitlines()
    llm_file = bool(A.JS_LLM_FILE.search(text))
    for i, l in enumerate(lines, 1):
        s = l.strip()
        if s.startswith(("//", "*", "/*")):
            continue
        win = "\n".join(lines[max(0, i - 4):i + 3])
        out_ref = re.search(r"(completion|response|result|output|message)s?\b[\w.\[\]!?]*\.(content|text|output_text)", l)
        if re.search(r"\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML\(|document\.write\(|dangerouslySetInnerHTML", l) \
                and not re.search(r"(DOMPurify|sanitize|escapeHtml)", l) and not re.search(r"=\s*['\"`][^$]*['\"`]\s*;?$", l):
            if llm_file and out_ref:
                a.add("AI015", rel, i, "model output inserted into the page as HTML", "HIGH")
            else:
                a.add("WEB011", rel, i, "variable data inserted as HTML (XSS)", "HIGH")
        if re.search(r"\b(exec|execSync|spawn)\(\s*(`[^`]*\$\{|[^'\"`)][^,)]*\+|\w+\s*[,)])", l) and \
                re.search(r"child_process|require\(['\"]child_process|from ['\"]child_process|exec", text):
            if llm_file and out_ref:
                a.add("AI015", rel, i, "model output flows into a shell command", "HIGH")
            elif re.search(r"\bexec(Sync)?\(", l):
                a.add("WEB009", rel, i, "shell command built from variable data", "HIGH")
        if re.search(r"\.(query|execute|raw)\(\s*(`[^`]*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{|['\"][^'\"]*(SELECT|INSERT|UPDATE|DELETE)[^'\"]*['\"]\s*\+)", l, re.I):
            a.add("WEB008", rel, i, "SQL built from strings", "HIGH")
        if re.search(r"\b(eval|new Function)\(\s*[^'\"`)\s]", l) and not (llm_file and out_ref):
            a.add("WEB010", rel, i, "eval of non-literal data", "HIGH")
        if re.search(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", l):
            a.add("WEB006", rel, i, "TLS certificate verification turned off", "HIGH")
        if re.search(r"createHash\(\s*['\"](md5|sha1)['\"]", l):
            a.add("WEB005", rel, i, "MD5/SHA-1 hash", "MEDIUM")
        if re.search(r"(token|secret|password|otp|nonce|key)\w*\s*[:=][^;]*Math\.random\(", l, re.I):
            a.add("WEB005", rel, i, "Math.random() used for a secret value", "MEDIUM")
        if re.search(r"(algorithms\s*:\s*\[[^\]]*['\"]none['\"])|jwt\.decode\(", l, re.I):
            a.add("WEB012", rel, i, "JWT decoded without verification or with the 'none' algorithm", "HIGH")
        if re.search(r"origin\s*:\s*(['\"]\*['\"]|true)", l) and re.search(r"credentials\s*:\s*true", win):
            a.add("WEB004", rel, i, "CORS allows any origin with credentials", "HIGH")
        if re.search(r"(unserialize\(|node-serialize)", l):
            a.add("WEB013", rel, i, "node-serialize unserialize() can run code", "HIGH")
        m = re.search(r"(password|passwd|secret|apiKey|api_key|token|clientSecret)\w*\s*[:=]\s*['\"]([^'\"]{8,})['\"]", l, re.I)
        if m and not NOT_SECRET_VALUE.search(m.group(2)) and not re.search(r"(process\.env|import\.meta\.env)", l):
            a.add("WEB007", rel, i, f"`{m.group(1)}` holds a hard-coded secret ({A.mask(m.group(2))})", "CRITICAL")
        if re.search(r"catch\s*(\(\s*\w*\s*\))?\s*\{\s*\}", l):
            a.add("WEB016", rel, i, "empty catch block swallows the error", "LOW")
        if re.search(r"console\.(log|info|debug)\([^)]*(password|token|secret|apiKey|ssn)", l, re.I):
            a.add("WEB015", rel, i, "logs a secret or personal value", "MEDIUM")
        if llm_file and A.JS_LLM_CALL.search(l) and "messages.create" not in l:
            call = "\n".join(lines[i - 1:i + 15])
            if not re.search(r"(max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens)", call):
                a.add("AI017", rel, i, "model call with no output-token cap", "LOW")
        if llm_file and re.search(r"res\.(json|send)\([^)]*(systemPrompt|SYSTEM_PROMPT|messages|context)\b", l):
            a.add("AI018", rel, i, "response returns model context to the client", "MEDIUM")


# --------------------------------------------------------------------------- infra / config text

def check_text(a, rel: str, text: str) -> None:
    """Dockerfiles, shell scripts, GitHub workflows, and JSON/YAML/TOML/.env configs."""
    if A.is_test_path(rel) and not a.cfg["include_tests"]:
        return
    name = Path(rel).name
    is_wf = rel.startswith(".github/workflows/") or "/.github/workflows/" in rel
    infra = name.startswith(("Dockerfile", "Containerfile")) or name.endswith((".Dockerfile", ".sh", ".bash")) or is_wf
    for i, l in enumerate(text.splitlines(), 1):
        if l.lstrip().startswith("#"):
            continue
        if infra and re.search(r"\b(curl|wget)\b[^|#]*\|\s*(sudo\s+)?(ba|z|k)?sh\b", l):
            a.add("WEB014", rel, i, "downloads a script and pipes it straight into a shell", "HIGH")
        if is_wf:
            m = re.search(r"uses:\s*([\w.-]+)/([\w./-]+)@([\w.-]+)", l)
            if m and m.group(1) not in ("actions", "github", "docker") and not re.fullmatch(r"[0-9a-f]{40}", m.group(3)):
                floating = m.group(3) in ("main", "master", "latest", "dev", "develop", "HEAD")
                a.add("WEB014", rel, i, f"third-party action {m.group(1)}/{m.group(2)}@{m.group(3)} is not pinned "
                      "to a commit SHA", "MEDIUM" if floating else "LOW")
            if re.search(r"pull_request_target", l):
                a.add("WEB004", rel, i, "pull_request_target runs with write secrets on fork code; check it never "
                      "checks out the PR head", "MEDIUM")
        if not infra and name not in A.LOCK_NAMES and name != A.MANIFEST_NAME:
            m = re.search(r"""['"]?([\w.-]*?(password|passwd|secret|api[_-]?key|apikey|token|client[_-]?secret|"""
                          r"""private[_-]?key))['"]?\s*[:=]\s*['"]?([^'"\s,}#]{8,})""", l, re.I)
            if m and not NOT_SECRET_VALUE.search(m.group(3)) and not re.search(r"(_env|_file|_path|_name|env)$", m.group(1), re.I) \
                    and not re.search(r"(\$\{\{|^\s*(echo|#|-|description)|\bno\s)", l, re.I) and re.match(r"""^\s*['"]?[\w.-]+['"]?\s*[:=]""", l):
                a.add("WEB007", rel, i, f"`{m.group(1)}` holds a hard-coded secret ({A.mask(m.group(3))})", "CRITICAL")
            if re.search(r"^\s*['\"]?(debug|DEBUG)['\"]?\s*[:=]\s*(true|True|1)\b", l):
                a.add("WEB004", rel, i, "debug turned on in configuration", "MEDIUM")

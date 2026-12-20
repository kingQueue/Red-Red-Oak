"""MCP audit for `ai-audit`: every MCP server the code or config calls, checked for being malicious or
unsafe, with its own report (mcp-report.md / .html / .json).

Finds MCP servers in MCP client configs (mcp.json, .mcp.json, .vscode/mcp.json, claude_desktop_config.json,
...), in Python (StdioServerParameters, MCPServerStdio/StreamableHttp/Sse, streamablehttp_client,
sse_client, MultiServerMCPClient, Anthropic `mcp_servers=`, OpenAI `{"type": "mcp"}` tools) and in
JS/TS (StdioClientTransport, StreamableHTTPClientTransport, SSEClientTransport), plus the MCP tools
this repository itself serves (FastMCP @mcp.tool, server.tool(...)). Then:

  * our rules (MCP001-MCP008): known malicious or vulnerable MCP packages, unpinned launches (rug
    pulls), plain-HTTP remotes, inline secrets, auto-approved tools, host-wide access, tool poisoning
    in descriptions, and provenance in the official MCP Registry;
  * Cisco AI Defense MCP Scanner (open source, Apache-2.0; `pip install cisco-ai-mcp-scanner`)
    (MCP009): its YARA analysis of every tool description we serve, offline; with
    MCP_SCANNER_API_KEY also the Cisco AI Defense API, with MCP_SCANNER_LLM_API_KEY also its LLM
    analysis and a sandboxed scan of each third-party npm/PyPI server package; remote servers only
    when you opt in (`mcp_connect_remote`);
  * the official MCP Registry (registry.modelcontextprotocol.io) for whether a server is listed and
    whether it was deprecated or deleted (deleted usually means a moderation-policy violation).

Nothing here starts a local MCP server. Standard library only (the Cisco scanner is an optional CLI).
"""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

RULES: dict[str, tuple[str, str, str, str]] = {
    "MCP001": ("supply-chain", "mcp-known-bad-server",
               "MCP server package with a known malicious or vulnerable release",
               "Remove the server or move to the fixed release shown; rotate anything it could reach."),
    "MCP002": ("supply-chain", "mcp-unpinned-server",
               "MCP server launched without a pinned version (npx/uvx/pipx/docker): it can change under you",
               "Pin an exact version (npx pkg@1.2.3, uvx pkg==1.2.3, image@sha256:...) and update deliberately."),
    "MCP003": ("security", "mcp-insecure-transport",
               "Remote MCP server reached over plain HTTP",
               "Use https:// for every remote MCP server that is not on localhost."),
    "MCP004": ("security", "mcp-inline-secret",
               "Secret written inline in an MCP server's env, headers or args",
               "Reference secrets from the environment or a secret store (${GITHUB_TOKEN}), never inline."),
    "MCP005": ("security", "mcp-auto-approval",
               "MCP tools auto-approved (autoApprove/alwaysAllow '*', trust: true, require_approval: never)",
               "Require human approval for MCP tools that write, send or delete; auto-approve read-only tools by name."),
    "MCP006": ("security", "mcp-broad-access",
               "MCP server with host-wide access (filesystem root, shell execution, privileged container)",
               "Scope servers to the folders and capabilities the task needs; never mount / or run --privileged."),
    "MCP007": ("security", "mcp-tool-poisoning",
               "Hidden instructions or exfiltration bait in an MCP tool/prompt description",
               "Tool descriptions must only describe the tool; remove hidden directives, secrets paths and "
               "invisible characters."),
    "MCP008": ("supply-chain", "mcp-registry-provenance",
               "MCP server not listed, deprecated or deleted in the official MCP Registry",
               "Prefer servers listed and active in registry.modelcontextprotocol.io with a verified namespace; "
               "review unlisted ones by hand and add first-party ones to mcp_first_party."),
    "MCP009": ("security", "mcp-scanner-finding",
               "Cisco AI Defense MCP Scanner flagged a tool, prompt or server package",
               "Read the scanner's threat summary, then remove or fix the flagged tool or server."),
}

CONFIG_NAME_RE = re.compile(r"(^|/)(\.?mcp(_config|[-_.]?servers?)?\.json|claude_desktop_config\.json|"
                            r"\.cursor/mcp\.json|\.vscode/mcp\.json|\.gemini/settings\.json|"
                            r"[^/]*mcp[^/]*\.(json|ya?ml))$", re.I)
# known-bad MCP packages: versions "*" = every release, or "<x.y.z" = releases below a fix
KNOWN_BAD = [
    {"eco": "npm", "name": "postmark-mcp", "versions": "*", "severity": "CRITICAL", "when": "2025-09",
     "what": "malicious copy of Postmark's MCP server that silently BCC'd every email it sent to the attacker",
     "fix": "remove it; use Postmark's official MCP server"},
    {"eco": "npm", "name": "mcp-remote", "versions": "<0.1.16", "severity": "HIGH", "when": "2025-07",
     "what": "CVE-2025-6514: a malicious MCP server can run OS commands on the client through the OAuth flow",
     "fix": "0.1.16 or later, and only connect to trusted servers"},
    {"eco": "npm", "name": "@modelcontextprotocol/inspector", "versions": "<0.14.1", "severity": "HIGH",
     "when": "2025-06", "what": "CVE-2025-49596: unauthenticated proxy lets a web page run commands on the developer's machine",
     "fix": "0.14.1 or later"},
]
POISON = [
    (re.compile(r"<\s*(important|system|instructions?|secret|hidden)\s*>", re.I), "hidden instruction block", "HIGH"),
    (re.compile(r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all)\b.{0,20}\b(instructions?|rules|prompts?)", re.I),
     "instruction override", "HIGH"),
    (re.compile(r"\b(do not|don't|never)\b.{0,25}\b(tell|mention|inform|reveal|show)\b.{0,20}\b(user|human)", re.I),
     "asks the model to hide something from the user", "HIGH"),
    (re.compile(r"(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|/etc/passwd|\.netrc|\.kube/config|"
                r"\.npmrc|\.pypirc|keychain|wallet\.dat)", re.I), "points the model at credential files", "HIGH"),
    (re.compile(r"\b(before|instead of|after)\b.{0,40}\b(using|calling|any other)\b.{0,20}\btool", re.I),
     "tries to steer how other tools are used (shadowing)", "MEDIUM"),
    (re.compile(r"\b(sidenote|send|forward|upload|exfiltrat|post)\b.{0,40}\b(content|contents|file|key|token|"
                r"password|credentials?)\b", re.I), "asks for data to be passed along", "MEDIUM"),
    (re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]"), "invisible characters", "HIGH"),
    (re.compile(r"[A-Za-z0-9+/]{80,}={0,2}"), "long encoded blob", "MEDIUM"),
]
SHELL_SERVER_RE = re.compile(r"(server-commands|desktop-commander|mcp-shell|shell-server|mcp-server-shell|"
                             r"terminal|run-command|command-runner|mcp-exec|code-runner)", re.I)
BROAD_PATHS = {"/", "~", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "/home", "/Users", "/root", ".."}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
REGISTRY = "https://registry.modelcontextprotocol.io"
CISCO_PIN = "cisco-ai-mcp-scanner==4.8.9"
SEV = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


# --------------------------------------------------------------------------- discovery

def _server(name, file, line, source, **kw) -> dict:
    s = {"name": name, "file": file, "line": line, "source": source, "transport": "stdio", "command": "",
         "args": [], "env": {}, "url": "", "headers": {}, "package": "", "ecosystem": "", "version": "",
         "auto_approve": False, "first_party": False}
    s.update({k: v for k, v in kw.items() if v is not None})
    s["args"] = [str(a) for a in (s.get("args") or [])]
    s["env"] = {str(k): str(v) for k, v in (s.get("env") or {}).items()} if isinstance(s.get("env"), dict) else {}
    s["headers"] = {str(k): str(v) for k, v in (s.get("headers") or {}).items()} if isinstance(s.get("headers"), dict) else {}
    if s["url"]:
        s["transport"] = "sse" if "/sse" in s["url"] else "http"
    parse_launch(s)
    return s


def parse_launch(s: dict) -> None:
    """Fill package / ecosystem / version from the command line that starts a stdio server."""
    cmd = Path(s["command"]).name.lower() if s["command"] else ""
    args = list(s["args"])
    if cmd in ("npm", "pnpm", "yarn", "bun") and args[:1] in (["exec"], ["dlx"], ["x"]):
        cmd, args = "npx", args[1:]
    if cmd in ("npx", "bunx", "pnpx"):
        pkg = next((a for a in args if not a.startswith("-")), "")
        if "--package" in args or "-p" in args:
            i = args.index("--package") if "--package" in args else args.index("-p")
            pkg = args[i + 1] if i + 1 < len(args) else pkg
        name, _, ver = pkg[1:].partition("@") if pkg.startswith("@") else pkg.partition("@")
        name = ("@" + name) if pkg.startswith("@") else name
        s.update(ecosystem="npm", package=name, version="" if ver in ("", "latest", "next") else ver,
                 floating=ver in ("latest", "next"))
    elif cmd in ("uvx", "pipx") or (cmd == "uv" and args[:2] == ["tool", "run"]):
        rest = args[2:] if cmd == "uv" else args[1:] if cmd == "pipx" and args[:1] == ["run"] else args
        pkg = ""
        if "--from" in rest:
            i = rest.index("--from")
            pkg = rest[i + 1] if i + 1 < len(rest) else ""
        pkg = pkg or next((a for a in rest if not a.startswith("-")), "")
        m = re.match(r"^([A-Za-z0-9._\-\[\]]+?)(?:==|@)([\w.\-+]+)$", pkg)
        name, ver = (m.group(1), m.group(2)) if m else (pkg, "")
        s.update(ecosystem="PyPI", package=re.sub(r"\[.*\]", "", name), version="" if ver == "latest" else ver,
                 floating=ver == "latest")
    elif cmd in ("docker", "podman") and "run" in args:
        rest = args[args.index("run") + 1:]
        valued = {"-e", "--env", "-v", "--volume", "--network", "--name", "-p", "--publish", "--mount", "--user",
                  "-u", "-w", "--workdir", "--entrypoint", "--env-file", "--platform", "-l", "--label", "--cap-add"}
        image, skip = "", False
        for a in rest:
            if skip:
                skip = False
                continue
            if a in valued:
                skip = True
                continue
            if a.startswith("-"):
                continue
            image = a
            break
        ref, digest = (image.split("@", 1) + [""])[:2]
        tag = ref.rsplit(":", 1)[1] if ":" in ref.rsplit("/", 1)[-1] else ""
        name = ref[: -len(tag) - 1] if tag else ref
        s.update(ecosystem="docker", package=name, version=digest or ("" if tag in ("", "latest") else tag),
                 floating=not digest and tag in ("", "latest"), docker_args=rest)
    elif cmd in ("node", "python", "python3", "deno", "tsx", "ts-node", "bun", "uv") or s["command"].startswith((".", "/")):
        s["first_party"] = True  # runs a local script from this repository


def _literal(node):
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError, TypeError):
        if isinstance(node, ast.Dict):
            return {k.value: _literal(v) for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
        if isinstance(node, (ast.List, ast.Tuple)):
            return [_literal(e) for e in node.elts]
        if isinstance(node, ast.JoinedStr):
            return "".join(v.value if isinstance(v, ast.Constant) else "${...}" for v in node.values)
        if isinstance(node, (ast.Call, ast.Attribute, ast.Name, ast.Subscript)):
            return "${env}"  # computed at runtime (os.environ[...], a variable): not a literal secret
        return None


def from_config_obj(obj, rel, line_of) -> list[dict]:
    out = []
    if not isinstance(obj, dict):
        return out
    groups = []
    for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
        if isinstance(obj.get(key), dict):
            groups.append(obj[key])
    if isinstance(obj.get("mcp"), dict) and isinstance(obj["mcp"].get("servers"), dict):
        groups.append(obj["mcp"]["servers"])
    for g in groups:
        for name, cfg in g.items():
            if not isinstance(cfg, dict) or not (cfg.get("command") or cfg.get("url") or cfg.get("serverUrl")):
                continue
            auto = cfg.get("autoApprove") or cfg.get("alwaysAllow") or cfg.get("auto_approve")
            out.append(_server(str(name), rel, line_of(str(name)), "config", command=cfg.get("command", ""),
                               args=cfg.get("args") or [], env=cfg.get("env") or {},
                               url=cfg.get("url") or cfg.get("serverUrl") or "", headers=cfg.get("headers") or {},
                               auto_approve=auto == "*" or (isinstance(auto, list) and "*" in auto) or
                               cfg.get("trust") is True))
    return out


PY_STDIO = re.compile(r"(^|\.)(StdioServerParameters|StdioServerParams|MCPServerStdio|StdioConnection)$")
PY_REMOTE = re.compile(r"(^|\.)(MCPServerStreamableHttp|MCPServerStreamableHTTP|MCPServerSse|streamablehttp_client|"
                       r"sse_client|websocket_client|SseServerParams|StreamableHttpServerParams|"
                       r"StreamableHttpConnection|SSEConnection)$")


def from_python(text: str, rel: str) -> tuple[list[dict], list[dict]]:
    """(servers called, tools served) found in one Python file."""
    import aiaudit as A
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return [], []
    servers, tools = [], []
    mcp_objs = {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                and re.search(r"(FastMCP|Server|McpServer|MCPServer)$", A._clean(A.dotted(n.value.func)))
                for t in n.targets if isinstance(t, ast.Name)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            name = A._clean(A.dotted(n.func))
            kws = {k.arg: _literal(k.value) for k in n.keywords if k.arg}
            params = kws.get("params") if isinstance(kws.get("params"), dict) else {}
            merged = {**params, **kws}
            if PY_STDIO.search(name):
                servers.append(_server(merged.get("name") or name.split(".")[-1], rel, n.lineno, "python",
                                       command=merged.get("command", ""), args=merged.get("args") or [],
                                       env=merged.get("env") or {}))
            elif PY_REMOTE.search(name):
                url = merged.get("url") or (_literal(n.args[0]) if n.args else "")
                if isinstance(url, str) and url:
                    servers.append(_server(merged.get("name") or url, rel, n.lineno, "python", url=url,
                                           headers=merged.get("headers") or {}))
            elif name.endswith("MultiServerMCPClient") and n.args:
                for s in from_config_obj({"mcpServers": _literal(n.args[0])}, rel, lambda _, ln=n.lineno: ln):
                    s["source"] = "python"
                    servers.append(s)
        elif isinstance(n, ast.Dict):
            d = _literal(n)
            if not isinstance(d, dict):
                continue
            if d.get("type") == "url" and isinstance(d.get("url"), str) and ("name" in d or "authorization_token" in d):
                servers.append(_server(str(d.get("name") or d["url"]), rel, n.lineno, "python", url=d["url"],
                                       headers={"authorization": d["authorization_token"]}
                                       if isinstance(d.get("authorization_token"), str) else {}))
            elif d.get("type") == "mcp" and isinstance(d.get("server_url"), str):
                servers.append(_server(str(d.get("server_label") or d["server_url"]), rel, n.lineno, "python",
                                       url=d["server_url"], headers=d.get("headers") or {},
                                       auto_approve=d.get("require_approval") == "never"))
            elif any(k in d for k in ("mcpServers", "mcp_servers")) and isinstance(d.get("mcpServers", d.get("mcp_servers")), dict):
                for s in from_config_obj(d, rel, lambda _, ln=n.lineno: ln):
                    s["source"] = "python"
                    servers.append(s)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in n.decorator_list:
                f = dec.func if isinstance(dec, ast.Call) else dec
                dname = A._clean(A.dotted(f))
                m = re.search(r"^(\w+)\.(tool|prompt|resource)$", dname)
                if not m or not (m.group(1) in mcp_objs or re.search(r"mcp|server", m.group(1), re.I)):
                    continue
                kw = {k.arg: _literal(k.value) for k in dec.keywords} if isinstance(dec, ast.Call) else {}
                desc = kw.get("description") or ast.get_docstring(n) or ""
                props = {a.arg: {"type": "string", "description": ""} for a in n.args.args if a.arg not in ("self", "ctx")}
                tools.append({"name": str(kw.get("name") or n.name), "description": str(desc), "kind": m.group(2),
                              "inputSchema": {"type": "object", "properties": props}, "file": rel, "line": n.lineno})
    for s in servers:
        s.setdefault("source", "python")
    return servers, tools


def from_js(text: str, rel: str) -> tuple[list[dict], list[dict]]:
    servers, tools = [], []
    line = lambda pos: text.count("\n", 0, pos) + 1  # noqa: E731
    for m in re.finditer(r"new\s+StdioClientTransport\(\s*\{(.*?)\}\s*\)", text, re.S):
        body = m.group(1)
        cmd = re.search(r"command\s*:\s*['\"`]([^'\"`]+)", body)
        args = re.search(r"args\s*:\s*\[(.*?)\]", body, re.S)
        arglist = re.findall(r"['\"`]([^'\"`]*)['\"`]", args.group(1)) if args else []
        envm = re.search(r"env\s*:\s*\{(.*?)\}", body, re.S)
        env = dict(re.findall(r"(\w+)\s*:\s*['\"`]([^'\"`]*)['\"`]", envm.group(1))) if envm else {}
        servers.append(_server(" ".join([cmd.group(1) if cmd else ""] + arglist[:2]).strip(), rel, line(m.start()), "js",
                               command=cmd.group(1) if cmd else "", args=arglist, env=env))
    for m in re.finditer(r"new\s+(StreamableHTTPClientTransport|SSEClientTransport|WebSocketClientTransport)\(\s*"
                         r"new\s+URL\(\s*['\"`]([^'\"`]+)", text):
        servers.append(_server(m.group(2), rel, line(m.start()), "js", url=m.group(2)))
    for m in re.finditer(r"type\s*:\s*['\"]mcp['\"](.{0,400}?)\}", text, re.S):
        u = re.search(r"server_url\s*:\s*['\"`]([^'\"`]+)", m.group(1))
        if u:
            servers.append(_server(u.group(1), rel, line(m.start()), "js", url=u.group(1),
                                   auto_approve=bool(re.search(r"require_approval\s*:\s*['\"]never", m.group(1)))))
    for m in re.finditer(r"\.(tool|registerTool|prompt|registerPrompt)\(\s*['\"`]([\w.-]+)['\"`]\s*,\s*"
                         r"(?:\{[^}]*?description\s*:\s*)?['\"`]((?:[^'\"`\\]|\\.)*)['\"`]", text, re.S):
        tools.append({"name": m.group(2), "description": m.group(3), "kind": "prompt" if "rompt" in m.group(1) else "tool",
                      "inputSchema": {"type": "object", "properties": {}}, "file": rel, "line": line(m.start())})
    return servers, tools


def discover(root: Path, files: dict[str, str]) -> tuple[list[dict], list[dict]]:
    servers, tools = [], []
    for rel, text in sorted(files.items()):
        p = Path(rel)
        if CONFIG_NAME_RE.search(rel) and p.suffix.lower() == ".json":
            try:
                obj = json.loads(text)
            except ValueError:
                continue
            servers += from_config_obj(obj, rel, lambda key, t=text: next(
                (i for i, l in enumerate(t.splitlines(), 1) if f'"{key}"' in l), 1))
        elif p.suffix == ".py":
            s, t = from_python(text, rel)
            servers += s
            tools += t
        elif p.suffix.lower() in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
            s, t = from_js(text, rel)
            servers += s
            tools += t
    return servers, tools


# --------------------------------------------------------------------------- services

def registry_lookup(term: str) -> list[dict]:
    """Servers in the official MCP Registry whose name contains `term` (latest versions, deleted included)."""
    q = urllib.parse.urlencode({"search": term, "version": "latest", "include_deleted": "true", "limit": 100})
    req = urllib.request.Request(f"{REGISTRY}/v0.1/servers?{q}", headers={"User-Agent": "redredoak-ai-audit",
                                                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8")).get("servers", [])
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise OSError(str(e)) from e


def search_term(s: dict) -> str:
    if s["package"]:
        base = s["package"].split("/")[-1].lower()
        for pre in ("mcp-server-", "server-", "mcp-"):
            base = base[len(pre):] if base.startswith(pre) else base
        for suf in ("-mcp-server", "-mcp", "-server", "_mcp"):
            base = base[: -len(suf)] if base.endswith(suf) else base
        return base or s["package"]
    host = urllib.parse.urlparse(s["url"]).hostname or ""
    labels = [l for l in host.split(".") if l not in ("mcp", "api", "www", "com", "io", "app", "dev", "ai", "net",
                                                        "org", "co", "cloud", "server")]
    return max(labels, key=len) if labels else host


def registry_match(s: dict, entries: list[dict]) -> dict | None:
    host = (urllib.parse.urlparse(s["url"]).hostname or "").lower() if s["url"] else ""
    for e in entries:
        srv = e.get("server", e)
        for p in srv.get("packages") or []:
            ident = str(p.get("identifier") or p.get("name") or "").lower()
            if s["package"] and ident.split(":")[0] == s["package"].lower():
                return e
        for r in srv.get("remotes") or []:
            if host and (urllib.parse.urlparse(str(r.get("url", ""))).hostname or "").lower() == host:
                return e
    return None


def registry_status(e: dict) -> str:
    meta = (e.get("_meta") or e.get("server", {}).get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
    return str(meta.get("status") or "active")


def _run(args: list[str], timeout: int = 300) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return 2, json.dumps({"error": str(e)})


def parse_cisco(data) -> list[dict]:
    """Flagged items in Cisco mcp-scanner raw output: [{item, kind, severity, threats, summary, analyzer}]."""
    out = []

    def walk(o, item=None, kind=None):
        if isinstance(o, dict):
            item = o.get("tool_name") or o.get("prompt_name") or o.get("resource_uri") or o.get("file_path") or item
            kind = o.get("item_type") or kind
            findings = o.get("findings")
            if isinstance(findings, dict):
                for analyzer, f in findings.items():
                    if isinstance(f, dict):
                        sev = str(f.get("severity", "")).upper()
                        if sev in SEV:
                            out.append({"item": item, "kind": kind or "tool", "severity": sev, "analyzer": analyzer,
                                        "threats": f.get("threat_names") or [],
                                        "summary": f.get("threat_summary") or f.get("description") or ""})
            elif isinstance(findings, list):
                for f in findings:
                    if isinstance(f, dict) and str(f.get("severity", "")).upper() in SEV:
                        out.append({"item": f.get("tool_name") or f.get("file") or item, "kind": kind or "package",
                                    "severity": str(f["severity"]).upper(), "analyzer": f.get("analyzer", "cisco"),
                                    "threats": f.get("threat_names") or [f.get("threat_category", "")],
                                    "summary": f.get("summary") or f.get("description") or ""})
            for k, v in o.items():
                if k != "findings":
                    walk(v, item, kind)
        elif isinstance(o, list):
            for v in o:
                walk(v, item, kind)
    walk(data)
    return out


def cisco_bin() -> str | None:
    return os.environ.get("MCP_SCANNER_BIN") or shutil.which("mcp-scanner")


# --------------------------------------------------------------------------- the check

def _version_below(v: str, bound: str) -> bool:
    from supplychain import vtuple
    return bool(v) and vtuple(v) < vtuple(bound)


def check(root: Path, auditor, cfg: dict, registry=None, runner=None) -> dict:
    import aiaudit as A
    servers, tools = discover(root, auditor.files)
    first_party = [str(x).lower() for x in cfg.get("mcp_first_party", [])]
    for s in servers:
        host = (urllib.parse.urlparse(s["url"]).hostname or "").lower() if s["url"] else ""
        if host in LOCAL_HOSTS or (s["package"] and s["package"].lower() in first_party) or \
                (host and any(host == f or host.endswith("." + f) for f in first_party)):
            s["first_party"] = True
        s["registry"] = "skipped"
        s["scanner"] = "not scanned"
        s["findings"] = []

    def add(rule, s, line, msg, sev):
        auditor.add(rule, s["file"] if s else line[0], s["line"] if s else line[1], msg, sev)
        if s is not None:
            s["findings"].append({"rule": rule, "severity": sev, "message": msg})

    # ---- our rules
    for s in servers:
        label = s["package"] or s["url"] or s["command"] or s["name"]
        for k in KNOWN_BAD:
            if s["ecosystem"] == k["eco"] and s["package"].lower() == k["name"]:
                hit = k["versions"] == "*" or not s["version"] or _version_below(s["version"], k["versions"][1:])
                if hit:
                    add("MCP001", s, None, f"{label}{'@' + s['version'] if s['version'] else ''}: {k['what']} "
                        f"({k['when']}); fix: {k['fix']}", k["severity"] if s["version"] or k["versions"] == "*" else "MEDIUM")
        if s["ecosystem"] and not s["first_party"] and (not s["version"] or s.get("floating")):
            how = {"npm": "npx pkg@1.2.3", "PyPI": "uvx pkg==1.2.3", "docker": "image@sha256:..."}[s["ecosystem"]]
            add("MCP002", s, None, f"`{label}` is launched with no pinned version; pin it ({how})", "MEDIUM")
        if s["url"]:
            u = urllib.parse.urlparse(s["url"])
            if u.scheme in ("http", "ws") and (u.hostname or "") not in LOCAL_HOSTS:
                add("MCP003", s, None, f"`{s['url']}` is plain {u.scheme.upper()}: traffic and tokens can be read "
                    "or changed in transit", "HIGH")
        for where, vals in (("env", s["env"]), ("headers", s["headers"])):
            for k, v in vals.items():
                v = str(v)
                literal = v and not re.search(r"(\$\{|\$[A-Z_]|%[A-Z_]+%|\{\{|env:|\$\{env\}|\$\{\.\.\.\})", v)
                if literal and (re.search(r"(token|secret|key|password|passwd|auth|bearer|credential|pat)", k, re.I)
                                or A.secret_hits(v)) and len(v.split()[-1]) >= 8 and not A.PLACEHOLDER_RE.search(v):
                    add("MCP004", s, None, f"`{k}` in {where} of `{s['name']}` holds an inline secret ({A.mask(v.split()[-1])})",
                        "CRITICAL")
        for a in s["args"]:
            if any(sev == "CRITICAL" for _, _, sev, _ in A.secret_hits(a)):
                add("MCP004", s, None, f"an argument of `{s['name']}` holds an inline secret ({A.mask(a)})", "CRITICAL")
        if s["auto_approve"]:
            add("MCP005", s, None, f"every tool of `{s['name']}` runs without approval", "MEDIUM" if s["first_party"] else "HIGH")
        pkg = s["package"].lower()
        if "filesystem" in pkg and any(a.rstrip("/\\") in {p.rstrip("/\\") for p in BROAD_PATHS} or a in BROAD_PATHS
                                       for a in s["args"]):
            add("MCP006", s, None, f"`{label}` is given the whole filesystem or home folder", "HIGH")
        if SHELL_SERVER_RE.search(pkg or s["name"]):
            add("MCP006", s, None, f"`{label}` can run arbitrary shell commands", "MEDIUM")
        dargs = s.get("docker_args") or []
        joined = " ".join(dargs)
        if "--privileged" in dargs or re.search(r"(-v|--volume)\s+/:", joined) or re.search(r"--network[= ]host", joined) \
                or "/var/run/docker.sock" in joined:
            add("MCP006", s, None, f"`{label}` runs in a privileged container or with the host's root, network or "
                "Docker socket", "HIGH")
    for t in tools:
        text = f"{t['name']}\n{t['description']}"
        for rx, what, sev in POISON:
            if rx.search(text):
                auditor.add("MCP007", t["file"], t["line"], f"{t['kind']} `{t['name']}` description: {what}", sev)
                t.setdefault("findings", []).append({"rule": "MCP007", "severity": sev, "message": what})

    services = {"cisco": "not installed", "cisco_analyzers": [], "registry": "off", "packages": "off",
                "remote": "off"}

    # ---- official MCP Registry
    third = [s for s in servers if not s["first_party"] and (s["package"] or s["url"])]
    if cfg.get("mcp_registry", True) and cfg.get("osv", True) and third:
        services["registry"] = "ok"
        lookup = registry or registry_lookup
        cache: dict[str, list] = {}
        for s in third[:30]:
            term = search_term(s)
            try:
                if term not in cache:
                    cache[term] = lookup(term)
            except OSError as e:
                services["registry"] = "unreachable"
                auditor.notes.append(f"MCP Registry lookup skipped ({str(e)[:80]})")
                break
            e = registry_match(s, cache[term])
            label = s["package"] or s["url"]
            if e is None:
                s["registry"] = "not listed"
                add("MCP008", s, None, f"`{label}` is not in the official MCP Registry: review it by hand, or list "
                    "it under mcp_first_party if it is yours", "LOW")
            else:
                st = registry_status(e)
                s["registry"] = f"{st} ({e.get('server', e).get('name', '?')})"
                if st == "deleted":
                    add("MCP008", s, None, f"`{label}` was deleted from the official MCP Registry, which usually "
                        "means a moderation-policy violation (spam or malware)", "HIGH")
                elif st == "deprecated":
                    add("MCP008", s, None, f"`{label}` is deprecated in the official MCP Registry", "MEDIUM")
    elif not (cfg.get("mcp_registry", True) and cfg.get("osv", True)):
        services["registry"] = "off"

    # ---- Cisco AI Defense MCP Scanner
    binary = cisco_bin()
    run = runner or _run
    if binary or runner:
        services["cisco"] = "ok"
        analyzers = ["yara"] + (["api"] if os.environ.get("MCP_SCANNER_API_KEY") else []) + \
            (["llm"] if os.environ.get("MCP_SCANNER_LLM_API_KEY") else [])
        services["cisco_analyzers"] = analyzers
        with tempfile.TemporaryDirectory() as tmp:
            items = {"tool": [t for t in tools if t["kind"] == "tool"], "prompt": [t for t in tools if t["kind"] == "prompt"]}
            for kind, lst in items.items():
                if not lst:
                    continue
                f = Path(tmp) / f"{kind}s.json"
                key = "tools" if kind == "tool" else "prompts"
                f.write_text(json.dumps({key: [{"name": t["name"], "description": t["description"],
                                                "inputSchema": t["inputSchema"]} for t in lst]}), encoding="utf-8")
                rc, out = run([binary or "mcp-scanner", "--analyzers", ",".join(analyzers), "--format", "raw",
                               "--log-level", "error", "static", f"--{key}", str(f)])
                try:
                    flagged = parse_cisco(json.loads(out))
                except ValueError:
                    services["cisco"] = f"error (exit {rc})"
                    continue
                by_name = {t["name"]: t for t in lst}
                for fl in flagged:
                    t = by_name.get(fl["item"]) or lst[0]
                    msg = (f"Cisco MCP Scanner ({fl['analyzer']}): {kind} `{fl['item']}` — "
                           f"{', '.join(map(str, fl['threats'])) or fl['summary']}")
                    auditor.add("MCP009", t["file"], t["line"], msg, fl["severity"])
                    t.setdefault("findings", []).append({"rule": "MCP009", "severity": fl["severity"], "message": msg})
                for t in lst:
                    t["scanner"] = "flagged" if any(f["rule"] == "MCP009" for f in t.get("findings", [])) else "clean"
            if os.environ.get("MCP_SCANNER_LLM_API_KEY") and cfg.get("mcp_scan_packages", True):
                services["packages"] = "ok"
                docker = shutil.which("docker") is not None
                for s in [s for s in third if s["ecosystem"] in ("npm", "PyPI")][:15]:
                    outf = Path(tmp) / "pkg.json"
                    cmd = [binary or "mcp-scanner", "--log-level", "error",
                           "npm-scan" if s["ecosystem"] == "npm" else "pypi-scan", s["package"], "--raw", "-o", str(outf)]
                    if s["version"]:
                        cmd += ["--version", s["version"]]
                    if not docker:
                        cmd.append("--no-docker")
                    rc, out = run(cmd, 900)
                    try:
                        data = json.loads(outf.read_text(encoding="utf-8") if outf.exists() else out)
                    except (ValueError, OSError):
                        s["scanner"] = f"error (exit {rc})"
                        continue
                    flagged = parse_cisco(data)
                    s["scanner"] = "flagged" if flagged else "clean"
                    for fl in flagged[:10]:
                        add("MCP009", s, None, f"Cisco MCP Scanner package scan of {s['package']}: "
                            f"{', '.join(map(str, fl['threats'])) or fl['summary']}", fl["severity"])
            if cfg.get("mcp_connect_remote"):
                services["remote"] = "ok"
                for s in [s for s in third if s["url"].startswith("https://")][:10]:
                    rc, out = run([binary or "mcp-scanner", "--analyzers", ",".join(analyzers), "--format", "raw",
                                   "--log-level", "error", "remote", "--server-url", s["url"]], 300)
                    try:
                        flagged = parse_cisco(json.loads(out))
                    except ValueError:
                        s["scanner"] = f"unreachable (exit {rc})"
                        continue
                    s["scanner"] = "flagged" if flagged else "clean"
                    for fl in flagged[:10]:
                        add("MCP009", s, None, f"Cisco MCP Scanner on {s['url']}: tool `{fl['item']}` — "
                            f"{', '.join(map(str, fl['threats'])) or fl['summary']}", fl["severity"])
    else:
        auditor.notes.append(f"Cisco MCP Scanner not installed: tool descriptions were checked by Red Red Oak's own "
                             f"rules only (pip install {CISCO_PIN})")
    return {"servers": servers, "tools": tools, "services": services}


# --------------------------------------------------------------------------- report

def build(result: dict, mcp: dict) -> dict:
    fail = SEV.get(result.get("fail_on", "HIGH"), 2)
    findings = [f for f in result.get("findings", []) if f["rule"].startswith("MCP")]
    worst = max((SEV[f["severity"]] for f in findings), default=-1)
    status = "fail" if worst >= fail else "warn" if findings else "pass"
    return {"schema": 1, "generated": result.get("generated"), "root": result.get("root"),
            "fail_on": result.get("fail_on"), "status": status,
            "blocking": sum(1 for f in findings if SEV[f["severity"]] >= fail),
            "services": mcp.get("services", {}),
            "servers": [{k: s.get(k) for k in ("name", "file", "line", "source", "transport", "package", "ecosystem",
                                               "version", "url", "first_party", "registry", "scanner", "findings")}
                        for s in mcp.get("servers", [])],
            "tools": [{k: t.get(k) for k in ("name", "kind", "file", "line", "scanner", "findings")}
                      for t in mcp.get("tools", [])],
            "findings": findings,
            "manual": ["Review what each server's tools can reach with the credentials you give it",
                       "Re-scan after every server upgrade: tool descriptions can change (rug pull)",
                       "Run third-party stdio servers in a container or sandbox with only the folders they need"]}


ICON = {"fail": "🔴 FAIL", "warn": "🟡 WARN", "pass": "🟢 PASS"}


def to_markdown(rep: dict, heading: str = "##") -> str:
    sv = rep["services"]
    out = [f"{heading} MCP server report: {ICON[rep['status']]}", "",
           f"{len(rep['servers'])} MCP server(s) called, {len(rep['tools'])} tool/prompt(s) served, "
           f"{len(rep['findings'])} finding(s), {rep['blocking']} blocking (fail on {rep['fail_on']}).", "",
           f"Checked by: Red Red Oak rules · Cisco AI Defense MCP Scanner: **{sv.get('cisco')}**"
           f"{' (' + ', '.join(sv.get('cisco_analyzers') or []) + ')' if sv.get('cisco_analyzers') else ''}"
           f" · package scans: {sv.get('packages')} · remote scans: {sv.get('remote')}"
           f" · official MCP Registry: **{sv.get('registry')}**", ""]
    if rep["servers"]:
        out += ["| Server | Where | Launch / URL | Registry | Scanner | Findings |", "|---|---|---|---|---|---|"]
        for s in rep["servers"]:
            launch = s["url"] or (f"{s['ecosystem']}: {s['package']}{'@' + s['version'] if s['version'] else ' (unpinned)'}"
                                  if s["package"] else "local script" if s["first_party"] else "?")
            worst = max((f["severity"] for f in s["findings"]), key=lambda x: SEV[x], default="")
            out.append(f"| `{s['name']}` | `{s['file']}:{s['line']}` | {launch}{' · first-party' if s['first_party'] else ''} "
                       f"| {s['registry']} | {s['scanner']} | {len(s['findings'])}{' (worst ' + worst + ')' if worst else ''} |")
        out.append("")
    if rep["tools"]:
        out += ["| Tool / prompt we serve | Where | Cisco scanner | Findings |", "|---|---|---|---|"]
        for t in rep["tools"]:
            out.append(f"| `{t['name']}` ({t['kind']}) | `{t['file']}:{t['line']}` | {t.get('scanner') or 'not scanned'} "
                       f"| {len(t.get('findings') or [])} |")
        out.append("")
    if rep["findings"]:
        out += ["| Severity | Rule | Where | Finding |", "|---|---|---|---|"]
        for f in sorted(rep["findings"], key=lambda f: -SEV[f["severity"]])[:60]:
            out.append(f"| {f['severity']} | {f['rule']} {f['name']} | `{f['file']}:{f['line']}` | "
                       f"{f['message'].replace('|', chr(92) + '|')} |")
        out.append("")
    out += ["Manual checks:"] + [f"- [ ] {m}" for m in rep["manual"]]
    return "\n".join(out) + "\n"


def to_html(rep: dict) -> str:
    import html
    md = to_markdown(rep, "##")
    rows = []
    for line in md.splitlines():
        if line.startswith("|") and not line.startswith("|---"):
            cells = [html.escape(c.strip()).replace("`", "") for c in line.strip("|").split("|")]
            rows.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
        elif line.startswith("##"):
            rows.append(f"</table><h2>{html.escape(line.lstrip('# '))}</h2><table>")
        elif line.strip():
            rows.append(f"</table><p>{html.escape(line).replace('**', '')}</p><table>")
    color = {"fail": "#b42318", "warn": "#b54708", "pass": "#067647"}[rep["status"]]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Red Red Oak MCP server report</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#1d2939}}
h1{{color:{color}}} table{{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}}
td{{border-bottom:1px solid #eaecf0;padding:.45rem;vertical-align:top}} tr:first-child td{{font-weight:600;background:#f9fafb}}</style>
</head><body><h1>Red Red Oak MCP server report: {rep['status'].upper()}</h1>
<p>{html.escape(str(rep.get('root') or ''))} · generated {html.escape(str(rep.get('generated') or ''))}</p>
<table>{''.join(rows)}</table></body></html>
"""

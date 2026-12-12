"""Model providers for the repair step.

  ollama     a local Ollama server (default; nothing leaves the machine)
  openai     any OpenAI-compatible Chat Completions API: OpenAI, Azure OpenAI, OpenRouter, Groq,
             Together, Mistral, Gemini's OpenAI endpoint, or local servers such as LM Studio,
             vLLM and llama.cpp (point --base-url at them)
  anthropic  the Anthropic Messages API (Claude)
  gemini     Google Gemini through its OpenAI-compatible endpoint (key: GEMINI_API_KEY)

API keys come from --api-key, or from an environment variable (--api-key-env, default
OPENAI_API_KEY / ANTHROPIC_API_KEY). Keys are never written to the config, logs or reports.
Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from redredoak import ScanError

PROVIDERS = ("ollama", "openai", "anthropic", "gemini")
DEFAULT_BASE = {"ollama": "http://127.0.0.1:11434",
                "openai": "https://api.openai.com/v1",
                "anthropic": "https://api.anthropic.com",
                "gemini": "https://generativelanguage.googleapis.com/v1beta/openai"}
DEFAULT_KEY_ENV = {"ollama": "", "openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY",
                   "gemini": "GEMINI_API_KEY"}
DEFAULT_MODEL = {"anthropic": "claude-opus-5-5", "gemini": "gemini-3.5-flash-lite"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


class ModelHTTPError(ScanError):
    def __init__(self, status: int, body: str, url: str):
        super().__init__(f"HTTP {status} from {url}: {body[:500]}")
        self.status, self.body = status, body


def parse_json_reply(text: str) -> dict:
    text = re.sub(r"(?s)^.*?</think>", "", text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"(?s)\{.*\}", text)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
    raise ScanError(f"model returned non-JSON: {text[:300]!r}")


class ModelClient:
    def __init__(self, provider: str, model: str, base_url: str, api_key: str = "", *,
                 num_ctx: int = 32768, temperature: float | None = 0.1, max_tokens: int = 16000,
                 timeout: int = 900, key_source: str = ""):
        self.provider, self.model = provider, model
        self.base_url = base_url.rstrip("/")
        self._key = api_key
        self.key_source = key_source
        self.num_ctx, self.temperature = num_ctx, temperature
        self.max_tokens, self.timeout = max_tokens, timeout

    def __str__(self) -> str:
        return f"{self.provider}:{self.model}"

    def __repr__(self) -> str:  # never show the key
        return f"ModelClient({self.provider!r}, {self.model!r}, {self.base_url!r})"

    @property
    def host(self) -> str:
        return urlparse(self.base_url).hostname or ""

    @property
    def cloud(self) -> bool:
        h = self.host.lower()
        return not (h in LOCAL_HOSTS or h.endswith(".localhost") or h.startswith("192.168.")
                    or h.startswith("10."))

    def describe(self) -> str:
        where = "cloud" if self.cloud else "local"
        key = f", key from {self.key_source}" if self._key else ""
        return f"{self.model} via {self.provider} at {self.host} ({where}{key})"

    # ------------------------------------------------------------------ http
    def _post(self, url: str, body: dict | None, headers: dict | None = None,
              timeout: int | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body_txt = e.read().decode("utf-8", "replace")
            if self._key:
                body_txt = body_txt.replace(self._key, "***")
            raise ModelHTTPError(e.code, body_txt, url) from None
        except urllib.error.URLError as e:
            hint = " Start Ollama and retry." if self.provider == "ollama" else ""
            raise ScanError(f"{self.provider} is not reachable at {url} ({e.reason}).{hint}") from None
        except TimeoutError:
            raise ScanError(f"{self.provider} did not answer within {timeout or self.timeout}s "
                            "(raise --model-timeout)") from None

    def _ladder(self, variants: list[dict], send) -> dict:
        """Try request variants from most to least structured; servers that reject a feature
        (json_schema, temperature, ...) answer 400/422 and the next variant is tried."""
        last = None
        for v in variants:
            try:
                return send(v)
            except ModelHTTPError as e:
                if e.status not in (400, 404, 422) or (e.status == 404 and "model" in e.body.lower()):
                    raise
                last = e
        raise last  # type: ignore[misc]

    # ------------------------------------------------------------------ ask
    def ask(self, system: str, prompt: str, schema: dict) -> dict:
        kind = "openai" if self.provider == "gemini" else self.provider  # same wire protocol
        return getattr(self, f"_ask_{kind}")(system, prompt, schema)

    def _ask_ollama(self, system: str, prompt: str, schema: dict) -> dict:
        opts = {"num_ctx": self.num_ctx}
        if self.temperature is not None:
            opts["temperature"] = self.temperature
        r = self._post(self.base_url + "/api/chat", {
            "model": self.model, "format": schema, "stream": False, "think": False,
            "keep_alive": "30m", "options": opts,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]})
        return parse_json_reply((r.get("message") or {}).get("content", ""))

    def _ask_openai(self, system: str, prompt: str, schema: dict) -> dict:
        headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
        msgs = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
        js = {"type": "json_schema", "json_schema": {"name": "result", "schema": schema}}
        t = {} if self.temperature is None else {"temperature": self.temperature}
        variants = [{"response_format": js, **t}, {"response_format": js},
                    {"response_format": {"type": "json_object"}}, {}]

        def send(v):
            r = self._post(self.base_url + "/chat/completions",
                           {"model": self.model, "messages": msgs, **v}, headers)
            ch = (r.get("choices") or [{}])[0]
            if ch.get("finish_reason") == "length":
                raise ScanError("the model's reply was cut off (output token limit)")
            return parse_json_reply((ch.get("message") or {}).get("content") or "")
        return self._ladder(variants, send)

    def _ask_anthropic(self, system: str, prompt: str, schema: dict) -> dict:
        base = re.sub(r"/v1$", "", self.base_url)
        headers = {"x-api-key": self._key, "anthropic-version": "2023-06-01"}
        tool = {"name": "submit_result", "description": "Return the result.", "input_schema": schema}
        body = {"model": self.model, "max_tokens": self.max_tokens, "system": system,
                "messages": [{"role": "user", "content": prompt}], "tools": [tool],
                "tool_choice": {"type": "tool", "name": "submit_result"}}
        t = {} if self.temperature is None else {"temperature": self.temperature}

        def send(v):
            r = self._post(base + "/v1/messages", {**body, **v}, headers)
            if r.get("stop_reason") == "max_tokens":
                raise ScanError("the model's reply was cut off at max_tokens (raise --max-tokens)")
            for block in r.get("content") or []:
                if block.get("type") == "tool_use":
                    return block.get("input") or {}
            text = "".join(b.get("text", "") for b in r.get("content") or [] if b.get("type") == "text")
            return parse_json_reply(text)
        return self._ladder([t, {}] if t else [{}], send)

    def ping(self) -> tuple[float, dict]:
        t0 = time.monotonic()
        r = self.ask("Reply with JSON only.", 'Return {"ok": true}.',
                     {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]})
        return time.monotonic() - t0, r


# --------------------------------------------------------------------------- config

def _ollama_models(base: str) -> set[str]:
    c = ModelClient("ollama", "", base, timeout=30)
    return {m["name"] for m in c._post(base.rstrip("/") + "/api/tags", None, timeout=30)
            .get("models", [])}


def from_config(cfg: dict) -> ModelClient:
    """Build the repair model client from the config (+ CLI overrides applied to it)."""
    provider = (cfg.get("fix_provider") or "ollama").lower()
    if provider not in PROVIDERS:
        raise ScanError(f"unknown provider {provider!r}; use one of {', '.join(PROVIDERS)}")
    base = (cfg.get("fix_base_url")
            or (cfg.get("ollama_url") if provider == "ollama" else "")
            or DEFAULT_BASE[provider])
    key_env = cfg.get("fix_api_key_env") or DEFAULT_KEY_ENV[provider]
    key, source = cfg.get("_api_key") or "", "--api-key" if cfg.get("_api_key") else ""
    if not key and key_env and os.environ.get(key_env):
        key, source = os.environ[key_env], f"${key_env}"
    model = cfg.get("fix_model") or ""
    temp = cfg.get("fix_temperature", 0.1)

    if provider == "ollama":
        installed = _ollama_models(base)
        if model:
            if model not in installed and f"{model}:latest" not in installed:
                raise ScanError(f"model {model!r} is not pulled in Ollama. Run: ollama pull {model}")
        else:
            prefs = cfg.get("fix_models") or []
            model = next((m for m in prefs if m in installed or f"{m}:latest" in installed), "")
            if not model:
                raise ScanError(f"none of fix_models {prefs} is pulled in Ollama (installed: "
                                f"{sorted(installed)}). Run: ollama pull "
                                f"{prefs[0] if prefs else 'qwen3-coder:30b'}, or pass --model")
    elif not model:
        model = DEFAULT_MODEL.get(provider, "")
        if not model:
            raise ScanError(f"--model is required for provider {provider} (e.g. the model id your "
                            "endpoint serves)")

    client = ModelClient(provider, model, base, key, num_ctx=int(cfg.get("fix_num_ctx", 32768)),
                         temperature=None if temp is None else float(temp),
                         max_tokens=int(cfg.get("fix_max_tokens", 16000)),
                         timeout=int(cfg.get("fix_model_timeout_sec", 900)), key_source=source)
    if provider != "ollama" and client.cloud and not key:
        raise ScanError(f"no API key for {provider}: set {key_env or 'an environment variable'} "
                        "(or --api-key-env NAME), or pass --api-key")
    return client

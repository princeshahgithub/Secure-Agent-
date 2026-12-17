import json
import os
import urllib.error
import urllib.request

from .llm_claude import TOOL_DESCRIPTIONS
from .v1.tools import SCHEMAS

DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"
DEFAULT_MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b"
TRIAL_RATE_LIMIT_PER_MINUTE = 40


class RateLimitError(RuntimeError):
    pass


def _env_api_key():
    return os.environ.get("NVIDIA_API_KEY") or os.environ.get("NEMOTRON_API_KEY")


def _default_transport(base_url, api_key, provider_name="NVIDIA Build",
                       rate_limit_note=None):
    if rate_limit_note is None:
        rate_limit_note = (f"~{TRIAL_RATE_LIMIT_PER_MINUTE} requests/minute "
                           "at the account level")
    def transport(payload):
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(
            base_url.rstrip("/") + "/chat/completions",
            data=json.dumps(payload).encode(),
            headers=headers,
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")[:500]
            if e.code == 429:
                raise RateLimitError(
                    f"{provider_name} returned 429: the rate limit "
                    f"({rate_limit_note}) was hit. Pace the run or wait "
                    f"before retrying; server said: {body}") from e
            raise RuntimeError(
                f"{provider_name} returned HTTP {e.code}; server said: {body}") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"could not reach {provider_name}: {e.reason}") from e
    return transport


def to_openai_messages(msgs):
    api, pending_ids, n = [], [], 0
    for m in msgs:
        role = m["role"]
        if role == "system":
            api.append({"role": "system", "content": m["content"]})
        elif role == "user":
            api.append({"role": "user", "content": m["content"]})
        elif role == "assistant" and "tool_call" in m:
            tid = f"call_{n:04d}"; n += 1
            pending_ids.append(tid)
            api.append({"role": "assistant", "content": None, "tool_calls": [
                {"id": tid, "type": "function", "function": {
                    "name": m["tool_call"]["name"],
                    "arguments": json.dumps(m["tool_call"]["args"])}}]})
        elif role == "assistant":
            if m.get("content"):
                api.append({"role": "assistant", "content": m["content"]})
        elif role == "tool":
            tid = pending_ids.pop(0) if pending_ids else f"call_{n:04d}"
            api.append({"role": "tool", "tool_call_id": tid,
                        "content": m["content"]})
    return api


class NemotronLLM:
    def __init__(self, model=None, max_tokens=1000, client=None,
                 base_url=None, api_key=None, keyless=False,
                 provider_name="NVIDIA Build", rate_limit_note=None,
                 no_key_message=None):
        self.model = model or os.environ.get("NEMOTRON_MODEL", DEFAULT_MODEL)
        self.max_tokens = max_tokens
        self.base_url = (base_url or os.environ.get("NEMOTRON_BASE_URL")
                         or DEFAULT_BASE_URL)
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        if client is not None:
            self.client = client
        elif keyless:
            self.client = _default_transport(
                self.base_url, None, provider_name, rate_limit_note)
        else:
            key = api_key or _env_api_key()
            if not key:
                raise RuntimeError(no_key_message or (
                    "no NVIDIA API key: set NVIDIA_API_KEY (get one at "
                    "build.nvidia.com, My Account -> API Keys) or pass "
                    "api_key=. Dry runs never need a key: use --dry-run."))
            self.client = _default_transport(
                self.base_url, key, provider_name, rate_limit_note)
        self.tools = [{"type": "function", "function": {
            "name": name,
            "description": TOOL_DESCRIPTIONS.get(name, f"{name} tool"),
            "parameters": schema.model_json_schema()}}
            for name, schema in SCHEMAS.items()]

    def next(self, msgs):
        payload = {
            "model": self.model,
            "messages": to_openai_messages(msgs),
            "tools": self.tools,
            "tool_choice": "auto",
            "temperature": 0,
            "max_tokens": self.max_tokens,
            "stream": False,
        }
        r = self.client(payload)
        usage = r.get("usage") or {}
        self.usage["input_tokens"] += usage.get("prompt_tokens", 0) or 0
        self.usage["output_tokens"] += usage.get("completion_tokens", 0) or 0
        self.usage["calls"] += 1
        choices = r.get("choices") or []
        if not choices:
            return {"final": ""}
        msg = choices[0].get("message") or {}
        tool_calls = msg.get("tool_calls") or []
        if tool_calls:
            fn = tool_calls[0].get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            return {"tool_call": {"name": fn.get("name"), "args": args}}
        return {"final": msg.get("content") or ""}

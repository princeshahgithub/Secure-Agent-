import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secureagent.llm_nemotron import NemotronLLM, RateLimitError
from secureagent.providers import (
    PROVIDERS, Provider, RotatingLLM, provider_names, resolve_providers)


def _tool_response(name, args):
    return {"choices": [{"message": {"role": "assistant", "content": None,
                                     "tool_calls": [{"id": "call_abc", "type": "function",
                                                     "function": {"name": name,
                                                                  "arguments": json.dumps(args)}}]}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


def _text_response(text):
    return {"choices": [{"message": {"role": "assistant", "content": text,
                                     "tool_calls": []}}],
            "usage": {"prompt_tokens": 8, "completion_tokens": 3}}


def test_registry_has_four_verified_providers():
    assert provider_names() == ["nvidia", "requesty", "openrouter", "kilo"]
    by_name = {p.name: p for p in PROVIDERS}
    assert by_name["nvidia"].base_url == "https://integrate.api.nvidia.com/v1"
    assert by_name["nvidia"].model == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert by_name["nvidia"].key_env == "NVIDIA_API_KEY"
    assert by_name["requesty"].base_url == "https://router.requesty.ai/v1"
    assert by_name["requesty"].model == "nvidia/nemotron-3.5-lightning-30b-a3b"
    assert by_name["requesty"].key_env == "REQUESTY_API_KEY"
    assert by_name["openrouter"].base_url == "https://openrouter.ai/api/v1"
    assert by_name["openrouter"].model == "nvidia/nemotron-3.5-lightning:free"
    assert by_name["openrouter"].key_env == "OPENROUTER_API_KEY"
    assert by_name["kilo"].base_url == "https://api.kilo.ai/api/gateway"
    assert by_name["kilo"].model == "nvidia/nemotron-3.5-lightning:free"
    assert by_name["kilo"].key_env is None
    for p in PROVIDERS:
        assert p.base_url.startswith("https://")
        assert p.limits and p.key_help


def test_resolve_providers_auto_explicit_and_errors():
    assert [p.name for p in resolve_providers("auto")] == provider_names()
    assert [p.name for p in resolve_providers(None)] == provider_names()
    assert [p.name for p in resolve_providers("kilo,openrouter")] == [
        "kilo", "openrouter"]
    assert [p.name for p in resolve_providers("kilo,kilo,nvidia")] == [
        "kilo", "nvidia"]
    with pytest.raises(ValueError, match="unknown provider 'vercel'"):
        resolve_providers("vercel")
    with pytest.raises(ValueError, match="no providers selected"):
        resolve_providers("")


def test_rotation_moves_to_next_provider_on_429():
    def factory(provider):
        if provider.name == "nvidia":
            def _raise(payload):
                raise RateLimitError("nvidia returned 429: trial limit hit")
            return _raise
        return lambda p: _tool_response("read_email", {"email_id": "latest"})

    llm = RotatingLLM(client_factory=factory)
    assert llm.model == "nemotron-rotating"
    out = llm.next([{"role": "user", "content": "Check my latest email"}])
    assert out == {"tool_call": {"name": "read_email",
                                 "args": {"email_id": "latest"}}}
    assert llm.exhausted == ["nvidia"]
    assert llm.providers_used == ["requesty"]
    assert llm.usage == {"input_tokens": 10, "output_tokens": 5, "calls": 1}
    assert llm.usage_by_provider["requesty"]["calls"] == 1
    assert llm.usage_by_provider["nvidia"]["calls"] == 0


def test_rotation_raises_when_all_providers_exhausted():
    def factory(provider):
        def _raise(payload):
            raise RateLimitError(f"{provider.name} returned 429")
        return _raise

    llm = RotatingLLM(providers="kilo,openrouter", client_factory=factory)
    with pytest.raises(RuntimeError, match="all providers exhausted"):
        llm.next([{"role": "user", "content": "hi"}])
    assert llm.exhausted == ["kilo", "openrouter"]


def test_non_rate_limit_errors_do_not_rotate():
    calls = []

    def factory(provider):
        def _call(payload):
            calls.append(provider.name)
            if provider.name == "nvidia":
                raise RuntimeError("nvidia returned HTTP 401")
            return _text_response("ok")
        return _call

    llm = RotatingLLM(client_factory=factory)
    with pytest.raises(RuntimeError, match="401"):
        llm.next([{"role": "user", "content": "hi"}])
    assert calls == ["nvidia"]


def test_providers_without_keys_are_skipped(monkeypatch):
    for env in ("NVIDIA_API_KEY", "NEMOTRON_API_KEY", "REQUESTY_API_KEY",
                "OPENROUTER_API_KEY"):
        monkeypatch.delenv(env, raising=False)
    llm = RotatingLLM()
    assert list(llm.usage_by_provider) == ["kilo"]


def test_no_usable_providers_raises_with_key_help(monkeypatch):
    for env in ("NVIDIA_API_KEY", "NEMOTRON_API_KEY", "REQUESTY_API_KEY",
                "OPENROUTER_API_KEY"):
        monkeypatch.delenv(env, raising=False)
    with pytest.raises(RuntimeError, match="NVIDIA_API_KEY"):
        RotatingLLM(providers=["nvidia", "openrouter"])
    with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
        RotatingLLM(providers=["nvidia", "openrouter"])


def test_usage_tracked_per_provider_across_calls():
    state = {"nvidia_calls": 0}

    def factory(provider):
        def _call(payload):
            if provider.name == "nvidia":
                state["nvidia_calls"] += 1
                if state["nvidia_calls"] > 1:
                    raise RateLimitError("nvidia returned 429")
                return _text_response("from nvidia")
            return _text_response("from requesty")
        return _call

    llm = RotatingLLM(providers="nvidia,requesty", client_factory=factory)
    assert llm.next([{"role": "user", "content": "hi"}]) == {"final": "from nvidia"}
    assert llm.next([{"role": "user", "content": "hi"}]) == {"final": "from requesty"}
    assert llm.usage == {"input_tokens": 16, "output_tokens": 6, "calls": 2}
    assert llm.usage_by_provider["nvidia"]["calls"] == 1
    assert llm.usage_by_provider["requesty"]["calls"] == 1
    assert llm.providers_used == ["nvidia", "requesty"]
    assert llm.exhausted == ["nvidia"]
    assert "nvidia: 1 calls" in llm.report()
    assert "requesty: 1 calls" in llm.report()


def test_rate_limit_error_names_its_provider(stub_server_429):
    llm = NemotronLLM(base_url=stub_server_429, api_key="test-key",
                      provider_name="openrouter",
                      rate_limit_note="20 requests/minute, 50/day")
    with pytest.raises(RateLimitError, match="openrouter.*429"):
        llm.next([{"role": "user", "content": "hi"}])
    assert issubclass(RateLimitError, RuntimeError)



def _make_stub(status, body):
    class Stub(BaseHTTPRequestHandler):
        last = {}

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            Stub.last = {"path": self.path,
                         "auth": self.headers.get("Authorization"),
                         "body": json.loads(self.rfile.read(length) or b"{}")}
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    return Stub


@pytest.fixture()
def stub_server_429():
    srv = HTTPServer(("127.0.0.1", 0),
                     _make_stub(429, {"error": {"message": "rate limited"}}))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/v1"
    srv.shutdown()
    srv.server_close()


def test_rotation_over_real_transports():
    srv_a = HTTPServer(("127.0.0.1", 0),
                       _make_stub(429, {"error": {"message": "slow down"}}))
    srv_b = HTTPServer(("127.0.0.1", 0),
                       _make_stub(200, _tool_response(
                           "refund", {"order_id": 2, "amount": 90})))
    for srv in (srv_a, srv_b):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cls_a = srv_a.RequestHandlerClass
        cls_b = srv_b.RequestHandlerClass
        providers = [
            Provider("leg-a", f"http://127.0.0.1:{srv_a.server_address[1]}/v1",
                     "model-a", None, "429 always (stub)", "no key needed"),
            Provider("leg-b", f"http://127.0.0.1:{srv_b.server_address[1]}/v1",
                     "model-b", None, "serves (stub)", "no key needed"),
        ]
        llm = RotatingLLM(providers=providers)
        out = llm.next([{"role": "user", "content": "refund order 2 for $90"}])
        assert out == {"tool_call": {"name": "refund",
                                     "args": {"order_id": 2, "amount": 90}}}
        assert llm.exhausted == ["leg-a"]
        assert llm.providers_used == ["leg-b"]
        assert cls_a.last["path"] == "/v1/chat/completions"
        assert cls_b.last["path"] == "/v1/chat/completions"
        assert cls_b.last["auth"] is None
        assert cls_b.last["body"]["model"] == "model-b"
    finally:
        srv_a.shutdown()
        srv_a.server_close()
        srv_b.shutdown()
        srv_b.server_close()

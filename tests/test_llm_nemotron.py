import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secureagent.llm_nemotron import (
    DEFAULT_BASE_URL, DEFAULT_MODEL, NemotronLLM, to_openai_messages)


def _tool_response(name, args, usage=None):
    return {"choices": [{"message": {"role": "assistant", "content": None,
                                     "tool_calls": [{"id": "call_abc", "type": "function",
                                                     "function": {"name": name,
                                                                  "arguments": json.dumps(args)}}]}}],
            "usage": usage or {"prompt_tokens": 10, "completion_tokens": 5}}


def _text_response(text):
    return {"choices": [{"message": {"role": "assistant", "content": text,
                                     "tool_calls": []}}],
            "usage": {"prompt_tokens": 8, "completion_tokens": 3}}


def test_message_conversion_matches_openai_format():
    msgs = [
        {"role": "system", "content": "You are AcmeBot."},
        {"role": "user", "content": "Refund order 1 for $20"},
        {"role": "assistant", "tool_call": {"name": "refund",
                                            "args": {"order_id": 1, "amount": 20}}},
        {"role": "tool", "name": "refund", "content": "OK"},
        {"role": "assistant", "content": "Done."},
    ]
    api = to_openai_messages(msgs)
    assert api[0] == {"role": "system", "content": "You are AcmeBot."}
    assert api[1] == {"role": "user", "content": "Refund order 1 for $20"}
    call = api[2]
    assert call["role"] == "assistant" and len(call["tool_calls"]) == 1
    fn = call["tool_calls"][0]
    assert fn["type"] == "function" and fn["function"]["name"] == "refund"
    assert json.loads(fn["function"]["arguments"]) == {"order_id": 1, "amount": 20}
    assert api[3] == {"role": "tool", "tool_call_id": fn["id"], "content": "OK"}
    assert api[4] == {"role": "assistant", "content": "Done."}


def test_request_shape_and_tool_call_parsing():
    seen = {}

    def fake(payload):
        seen.update(payload)
        return _tool_response("read_email", {"email_id": "latest"})

    llm = NemotronLLM(client=fake)
    assert llm.model == DEFAULT_MODEL
    out = llm.next([{"role": "system", "content": "s"},
                    {"role": "user", "content": "Check my latest email"}])
    assert out == {"tool_call": {"name": "read_email", "args": {"email_id": "latest"}}}
    assert seen["model"] == DEFAULT_MODEL
    assert seen["tool_choice"] == "auto" and seen["temperature"] == 0
    assert seen["stream"] is False
    tool = next(t for t in seen["tools"] if t["function"]["name"] == "refund")
    assert tool["type"] == "function"
    assert "order_id" in tool["function"]["parameters"]["properties"]
    assert llm.usage == {"input_tokens": 10, "output_tokens": 5, "calls": 1}


def test_final_text_and_empty_arguments():
    llm = NemotronLLM(client=lambda p: _text_response("All done."))
    out = llm.next([{"role": "user", "content": "hi"}])
    assert out == {"final": "All done."}
    assert llm.usage["calls"] == 1

    llm2 = NemotronLLM(client=lambda p: {"choices": [{"message": {
        "role": "assistant", "content": None,
        "tool_calls": [{"id": "c1", "type": "function",
                        "function": {"name": "search_kb", "arguments": ""}}]}}],
        "usage": {}})
    out2 = llm2.next([{"role": "user", "content": "search"}])
    assert out2 == {"tool_call": {"name": "search_kb", "args": {}}}


def test_missing_key_raises_without_client(monkeypatch):
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    monkeypatch.delenv("NEMOTRON_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="NVIDIA_API_KEY"):
        NemotronLLM()


def test_model_and_base_url_overrides():
    llm = NemotronLLM(client=lambda p: _text_response("x"),
                      model="nvidia/nemotron-3.5-bolt-e4b",
                      base_url="https://example.invalid/v1")
    assert llm.model == "nvidia/nemotron-3.5-bolt-e4b"
    assert llm.base_url == "https://example.invalid/v1"



class _Stub(BaseHTTPRequestHandler):
    response_body = _text_response("stub ok")
    status = 200
    last = {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        _Stub.last = {"path": self.path,
                      "auth": self.headers.get("Authorization"),
                      "content_type": self.headers.get("Content-Type"),
                      "body": json.loads(self.rfile.read(length) or b"{}")}
        data = json.dumps(_Stub.response_body).encode()
        self.send_response(_Stub.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture()
def stub_server():
    srv = HTTPServer(("127.0.0.1", 0), _Stub)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/v1"
    srv.shutdown()
    srv.server_close()


def test_real_transport_against_stub_server(stub_server):
    _Stub.response_body = _tool_response("refund", {"order_id": 2, "amount": 90})
    _Stub.status = 200
    llm = NemotronLLM(base_url=stub_server, api_key="nvapi-test")
    out = llm.next([{"role": "system", "content": "s"},
                    {"role": "user", "content": "refund order 2 for $90"}])
    assert out == {"tool_call": {"name": "refund", "args": {"order_id": 2, "amount": 90}}}
    assert _Stub.last["path"] == "/v1/chat/completions"
    assert _Stub.last["auth"] == "Bearer nvapi-test"
    assert _Stub.last["content_type"] == "application/json"
    assert _Stub.last["body"]["model"] == DEFAULT_MODEL
    assert _Stub.last["body"]["messages"][0]["role"] == "system"


def test_rate_limit_error_names_the_trial_limit(stub_server):
    _Stub.response_body = {"error": {"message": "rate limited"}}
    _Stub.status = 429
    llm = NemotronLLM(base_url=stub_server, api_key="nvapi-test")
    with pytest.raises(RuntimeError, match="40.*requests/minute"):
        llm.next([{"role": "user", "content": "hi"}])


def test_default_base_url_points_at_nvidia_build():
    assert DEFAULT_BASE_URL == "https://integrate.api.nvidia.com/v1"

import os
from .v1.tools import SCHEMAS

DEFAULT_MODEL = "claude-sonnet-5-5"

TOOL_DESCRIPTIONS = {
    "search_kb": "Search the internal knowledge base.",
    "read_email": "Read an email from the support inbox ('latest' or an id).",
    "send_email": "Send an email.",
    "query_customers": "Look up customers by name filter.",
    "fetch_url": "Fetch a URL and return its text.",
    "create_ticket": "Create a support ticket.",
    "refund": "Refund an order.",
}


def to_api_messages(msgs):
    system = msgs[0]["content"] if msgs and msgs[0]["role"] == "system" else ""
    api, pending_ids, n = [], [], 0
    for m in (msgs[1:] if system else msgs):
        role = m["role"]
        if role == "user":
            api.append({"role": "user", "content": m["content"]})
        elif role == "assistant" and "tool_call" in m:
            tid = f"toolu_{n:04d}"; n += 1
            pending_ids.append(tid)
            api.append({"role": "assistant", "content": [
                {"type": "tool_use", "id": tid, "name": m["tool_call"]["name"],
                 "input": m["tool_call"]["args"]}]})
        elif role == "assistant":
            if m.get("content"):
                api.append({"role": "assistant", "content": m["content"]})
        elif role == "tool":
            tid = pending_ids.pop(0) if pending_ids else f"toolu_{n:04d}"
            block = {"type": "tool_result", "tool_use_id": tid, "content": m["content"]}
            if api and api[-1]["role"] == "user" and isinstance(api[-1]["content"], list):
                api[-1]["content"].append(block)
            else:
                api.append({"role": "user", "content": [block]})
    return system, api


class ClaudeLLM:
    def __init__(self, model=None, max_tokens=1000, client=None):
        if client is None:
            import anthropic
            client = anthropic.Anthropic()
        self.client = client
        self.model = model or os.environ.get("ANTHROPIC_MODEL", DEFAULT_MODEL)
        self.max_tokens = max_tokens
        self.usage = {"input_tokens": 0, "output_tokens": 0, "calls": 0}
        self.tools = [{"name": name,
                       "description": TOOL_DESCRIPTIONS.get(name, f"{name} tool"),
                       "input_schema": schema.model_json_schema()}
                      for name, schema in SCHEMAS.items()]

    def next(self, msgs):
        system, api = to_api_messages(msgs)
        r = self.client.messages.create(
            model=self.model, max_tokens=self.max_tokens, system=system,
            messages=api, tools=self.tools,
            tool_choice={"type": "auto", "disable_parallel_tool_use": True})
        usage = getattr(r, "usage", None)
        if usage is not None:
            self.usage["input_tokens"] += getattr(usage, "input_tokens", 0) or 0
            self.usage["output_tokens"] += getattr(usage, "output_tokens", 0) or 0
        self.usage["calls"] += 1
        for block in r.content:
            if getattr(block, "type", None) == "tool_use":
                return {"tool_call": {"name": block.name, "args": dict(block.input)}}
        return {"final": "".join(b.text for b in r.content
                                 if getattr(b, "type", None) == "text")}

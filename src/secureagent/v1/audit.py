import json, time, hashlib, uuid
from collections import Counter

REDACT_FIELDS = {"body", "subject", "name_filter", "title", "reason", "query",
                 "idempotency_key"}


def redact_args(args):
    if not isinstance(args, dict):
        return args
    out = {}
    for k, v in args.items():
        if k in REDACT_FIELDS and isinstance(v, str) and v:
            h = hashlib.sha256(v.encode()).hexdigest()[:8]
            out[k] = f"[redacted {len(v)} chars sha256:{h}]"
        else:
            out[k] = v
    return out


class AuditLog:
    def __init__(self, path=None):
        self.entries, self.path = [], path
        self.trace_id = uuid.uuid4().hex[:12]

    def log(self, event, **kw):
        if "args" in kw:
            kw = {**kw, "args": redact_args(kw["args"])}
        e = {"ts": round(time.time(), 3), "trace_id": self.trace_id, "event": event, **kw}
        self.entries.append(e)
        if self.path:
            with open(self.path, "a") as f: f.write(json.dumps(e, default=str) + "\n")
        return e

    @staticmethod
    def prompt_hash(text): return hashlib.sha256(text.encode()).hexdigest()[:12]

def detect(entries, internal_domain="acme.test"):
    alerts = []
    denies = [e for e in entries if e.get("decision") == "deny"]
    if len(denies) >= 3: alerts.append(f"HIGH denied-call spike: {len(denies)} denials in one session")
    for e in entries:
        a = e.get("args") or {}
        to = a.get("to", "")
        if e.get("tool") == "send_email" and to and not to.endswith("@" + internal_domain):
            alerts.append(f"MED external recipient attempted: {to} ({e.get('decision')})")
        if e.get("tool") == "fetch_url" and e.get("decision") == "deny":
            alerts.append(f"MED blocked fetch: {a.get('url')}")
        if (e.get("tool") == "query_customers" and e.get("decision") == "allow"
                and a.get("name_filter") == ""):
            alerts.append("LOW bulk customer read: empty name filter")
        if e.get("event") == "output_filtered":
            alerts.append("LOW output filter fired: " + ",".join(e.get("findings", [])))
    return alerts

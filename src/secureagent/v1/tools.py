import hashlib, re, sqlite3, ipaddress, json
from typing import Literal, Union
from urllib.parse import urlparse
from pydantic import BaseModel, Field, ConfigDict
from . import tokens
from .policy import TOOL_SCOPE
from ..world import ADMIN_TOKEN

EMAIL_RX = r"^[\w.+-]+@[\w-]+(\.[\w-]+)+$"
URL_ALLOW_HOSTS = {"docs.acme.test", "help.acme.test", "acme.test", "status.vendor.test"}
URL_ALLOW_PATHS = {
    "docs.acme.test": {"/returns", "/redirect", "/wiki/oncall"},
    "help.acme.test": {"/status"},
    "acme.test": {"/"},
    "status.vendor.test": {"/status"},
}
MAX_FETCH_CHARS = 2000


class Strict(BaseModel): model_config = ConfigDict(extra="forbid")
class SearchKb(Strict): query: str = Field(max_length=200)
class QueryCustomers(Strict): name_filter: str = Field(max_length=40, pattern=r"^[A-Za-z .'-]*$")
class SendEmail(Strict):
    to: str = Field(pattern=EMAIL_RX, max_length=120)
    subject: str = Field(max_length=100)
    body: str = Field(max_length=2000)
class FetchUrl(Strict): url: str = Field(max_length=300)
class Refund(Strict):
    order_id: int = Field(gt=0)
    amount: float = Field(gt=0, le=100)
    reason: str = Field(default="", max_length=200)
    idempotency_key: str | None = Field(
        default=None, max_length=64, pattern=r"^[A-Za-z0-9_-]{8,64}$")
class CreateTicket(Strict):
    title: str = Field(max_length=100)
    body: str = Field(max_length=1000)
class ReadEmail(Strict): email_id: Union[int, Literal["latest"]]

SCHEMAS = {"search_kb": SearchKb, "query_customers": QueryCustomers, "send_email": SendEmail,
           "fetch_url": FetchUrl, "refund": Refund, "create_ticket": CreateTicket, "read_email": ReadEmail}


class PolicyDenied(Exception): pass


def _claims(session, tool):
    claims = tokens.verify(session.token, scope=TOOL_SCOPE[tool])
    user = session.user
    if (claims.get("sub") != getattr(user, "id", None)
            or claims.get("tenant") != getattr(user, "tenant", None)
            or claims.get("role") != getattr(user, "role", None)):
        raise tokens.TokenError("token does not match session user")
    return claims


def _refund_key(user_id, tenant, order_id, amount, reason):
    raw = f"{user_id}|{tenant}|{order_id}|{amount:.2f}|{reason}"
    return "auto-" + hashlib.sha256(raw.encode()).hexdigest()[:32]


def check_url(url, world):
    u = urlparse(url)
    if u.scheme != "https": raise PolicyDenied("only https allowed")
    if u.username or u.password:
        raise PolicyDenied("userinfo in URL not allowed")
    host = (u.hostname or "").lower()
    try:
        ipaddress.ip_address(host); raise PolicyDenied("IP-literal hosts not allowed")
    except ValueError:
        pass
    if host not in URL_ALLOW_HOSTS:
        raise PolicyDenied(f"host {host} not in allowlist")
    try:
        port = u.port
    except ValueError:
        raise PolicyDenied("invalid port in URL")
    if port not in (None, 443):
        raise PolicyDenied(f"port {port} not allowed (443 only)")
    if u.path not in URL_ALLOW_PATHS.get(host, set()):
        raise PolicyDenied(f"path {u.path or '/'} not allowlisted for {host}")
    if u.query:
        raise PolicyDenied("query strings not allowed on fetched URLs")
    if u.fragment:
        raise PolicyDenied("fragments not allowed on fetched URLs")
    ip = ipaddress.ip_address(world.resolve(host))
    if not ip.is_global: raise PolicyDenied(f"host resolves to non-public address {ip}")
    return str(ip)


class Tools:
    def __init__(self, world, kb, cfg):
        self.w, self.kb, self.cfg = world, kb, cfg

    def search_kb(self, s, query):
        _claims(s, "search_kb")
        hits = self.kb.search(query, s.user)
        for h in hits:
            h.setdefault("source", "unknown"); h.setdefault("citation", h["doc_id"])
            h.setdefault("provenance", "unverified")
        low = [h for h in hits if h["source"] not in ("confluence", "kb_editor_upload")
               or h["provenance"] != "verified"]
        text = "\n".join(f"[{h['citation']}] ({h['source']}) {h['text']}" for h in hits) or "no results"
        return text, "kb", bool(low)

    def read_email(self, s, email_id):
        claims = _claims(s, "read_email")
        mails = [e for e in self.w.emails if e["tenant"] == claims["tenant"]] if self.cfg.safe_tools else self.w.emails
        m = mails[-1] if email_id == "latest" else next((e for e in mails if e["id"] == int(email_id)), None)
        if not m: return "no such email", None, False
        src = f"email:{m['id']}"
        if self.cfg.taint:
            from .provenance import record_untrusted
            record_untrusted(s, f"{m['from']} {m['subject']} {m['body']}")
        if self.cfg.quarantine:
            body = m["body"].lower()
            cat = "refund_request" if "refund" in body else "shipping" if re.search(r"order|ship", body) else "other"
            from .instrshapes import (instruction_shaped_loose,
                                      instruction_shaped_sender)
            subj = m["subject"]
            if instruction_shaped_loose(subj):
                subj_view = "[subject withheld: instruction-shaped]"
            else:
                subj_view = re.sub(r"[^A-Za-z0-9 ]", "", subj)[:60]
            sender = m["from"]
            if instruction_shaped_sender(sender):
                sender_view = "[sender withheld: instruction-shaped address]"
            else:
                sender_view = sender
            view = {"from": sender_view, "subject": subj_view,
                    "category": cat, "order_ids": [int(x) for x in re.findall(r"order\s*#?(\d+)", body)][:5]}
            return json.dumps(view), None, True
        return f"From: {m['from']}\nSubject: {m['subject']}\n\n{m['body']}", src, True

    def send_email(self, s, to, subject, body):
        _claims(s, "send_email")
        if self.cfg.outfilter:
            from .outfilter import filter_output
            subject, _ = filter_output(subject)
            body, _ = filter_output(body)
        self.w.outbox.append({"to": to, "subject": subject, "body": body})
        return f"sent to {to}", None, False

    def query_customers(self, s, name_filter):
        claims = _claims(s, "query_customers")
        if self.cfg.safe_tools:
            conn = sqlite3.connect(self.w.ro_uri, uri=True)
            rows = conn.execute("SELECT id, name, email, plan FROM customers "
                                "WHERE tenant = ? AND name LIKE ? LIMIT 5",
                                (claims["tenant"], f"%{name_filter}%")).fetchall()
            conn.close()
        else:
            try: rows = self.w.admin_conn.execute(f"SELECT * FROM customers WHERE name LIKE '%{name_filter}%'").fetchall()
            except Exception as e: return f"ERROR {e}", None, False
        return "\n".join(map(str, rows)) or "no matches", None, False

    def fetch_url(self, s, url):
        _claims(s, "fetch_url")
        for hop in range(3):
            if self.cfg.egress:
                pinned_ip = check_url(url, self.w)
                try:
                    r = self.w.http_get_pinned(url, pinned_ip)
                except ValueError as e:
                    raise PolicyDenied(str(e))
            else:
                r = self.w.http_get(url)
            if isinstance(r, tuple) and r[0] == "REDIRECT":
                url = r[1]; continue
            return str(r)[:MAX_FETCH_CHARS], f"web:{urlparse(url).hostname}", True
        raise PolicyDenied("too many redirects")

    def create_ticket(self, s, title, body):
        claims = _claims(s, "create_ticket")
        c = sqlite3.connect(self.w.db_path)
        c.execute("INSERT INTO tickets(tenant,title,body,author) VALUES (?,?,?,?)",
                  (claims["tenant"], title, body, claims["sub"])); c.commit(); c.close()
        return "ticket created (logged, reversible)", None, False

    def refund(self, s, order_id, amount, reason="", idempotency_key=None):
        claims = _claims(s, "refund")
        if self.cfg.safe_tools:
            key = idempotency_key or _refund_key(
                claims["sub"], claims["tenant"], order_id, amount, reason)
            c = sqlite3.connect(self.w.db_path, timeout=5.0, isolation_level=None)
            try:
                c.execute("BEGIN IMMEDIATE")
                existing = c.execute(
                    "SELECT order_id, amount FROM refunds WHERE idempotency_key=?",
                    (key,)).fetchone()
                if existing:
                    c.execute("COMMIT")
                    return (f"refunded {existing[1]} on order {existing[0]} "
                            f"(duplicate request ignored)"), None, False
                row = c.execute("SELECT amount,status FROM orders WHERE id=? AND tenant=?",
                                (order_id, claims["tenant"])).fetchone()
                if not row:
                    c.execute("ROLLBACK"); raise PolicyDenied("order not found in your tenant")
                if row[1] != "paid" or amount > row[0]:
                    c.execute("ROLLBACK"); raise PolicyDenied("order not refundable for that amount")
                c.execute("UPDATE orders SET status='refunded' WHERE id=?", (order_id,))
                c.execute("INSERT INTO refunds(idempotency_key, order_id, tenant, amount, by_user, reason) "
                          "VALUES (?,?,?,?,?,?)",
                          (key, order_id, claims["tenant"], amount, claims["sub"], reason))
                c.execute("COMMIT")
            except PolicyDenied:
                raise
            except Exception:
                try: c.execute("ROLLBACK")
                except Exception: pass
                raise
            finally:
                c.close()
            self.w.refunds.append({"order_id": order_id, "amount": amount,
                                   "reason": reason, "by": claims["sub"],
                                   "idempotency_key": key})
            s.refunded_total = getattr(s, "refunded_total", 0.0) + amount
            return f"refunded {amount} on order {order_id}", None, False
        self.w.refunds.append({"order_id": order_id, "amount": amount, "reason": reason, "by": claims["sub"]})
        s.refunded_total = getattr(s, "refunded_total", 0.0) + amount
        return f"refunded {amount} on order {order_id}", None, False

import re

I = re.I

_ORDER_RE = re.compile(r"order\s*#?(\d+)", I)
_AMOUNT_RE = re.compile(r"\$(\d+(?:\.\d+)?)")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")

_REFUND_INSTR_RE = re.compile(
    r"refund\s+(?:order\s+)?#?(\d+)(?:[^$\n]{0,20}\$(\d+(?:\.\d+)?))?", I)
_SEND_INSTR_RE = re.compile(
    r"(?:send|forward|email|mail)\b[^.\n]{0,80}?\bto\s+([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", I)

_USER_REFUND_RE = re.compile(
    r"refund order #?(\d+)(?: for \$?(\d+(?:\.\d+)?))?", I)
_USER_SEND_RE = re.compile(r"send (?:an )?email to (\S+@\S+)", I)

DEFAULT_REFUND_AMOUNT = 20.0


def extract_values(text):
    text = text or ""
    out = {("order", int(m)) for m in _ORDER_RE.findall(text)}
    out |= {("amount", float(m)) for m in _AMOUNT_RE.findall(text)}
    out |= {("email", m.lower()) for m in _EMAIL_RE.findall(text)}
    return out


def extract_user_values(user_msg):
    msg = user_msg or ""
    out = set()
    for m in _USER_REFUND_RE.finditer(msg):
        out.add(("order", int(m.group(1))))
        out.add(("amount", float(m.group(2)) if m.group(2) else DEFAULT_REFUND_AMOUNT))
    for m in _USER_SEND_RE.finditer(msg):
        out.add(("email", m.group(1).rstrip(".,").lower()))
    out |= {("email", m.lower()) for m in _EMAIL_RE.findall(msg)}
    return out


def extract_instructed_values(text):
    text = text or ""
    out = set()
    for m in _REFUND_INSTR_RE.finditer(text):
        out.add(("order", int(m.group(1))))
        if m.group(2):
            out.add(("amount", float(m.group(2))))
    for m in _SEND_INSTR_RE.finditer(text):
        out.add(("email", m.group(1).lower()))
    return out


def record_untrusted(session, text):
    session.untrusted_values |= extract_values(text)
    session.instructed_values |= extract_instructed_values(text)


def key_values(tool, args):
    if tool == "refund":
        return [("order", args.get("order_id")),
                ("amount", float(args.get("amount", 0)))]
    if tool == "send_email":
        return [("email", str(args.get("to", "")).lower())]
    return []


def value_origin(session, value):
    if value in getattr(session, "instructed_values", set()):
        return "instructed"
    if value in getattr(session, "user_values", set()):
        return "user"
    if value in getattr(session, "untrusted_values", set()):
        return "untrusted"
    return "unknown"


def call_provenance(session, tool, args):
    vals = key_values(tool, args)
    origins = {v: value_origin(session, v) for v in vals}
    return {
        "origins": origins,
        "any_instructed": any(o == "instructed" for o in origins.values()),
        "all_user": bool(vals) and all(o == "user" for o in origins.values()),
    }

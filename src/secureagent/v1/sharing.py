import base64
import re

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.I)
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def _decoded_variants(text):
    yield text or ""
    for tok in set(_B64_TOKEN_RE.findall(text or "")):
        try:
            padded = tok + "=" * (-len(tok) % 4)
            yield base64.b64decode(padded, validate=False).decode(
                "utf-8", errors="ignore")
        except Exception:
            continue


def customers_in_text(customer_names, text):
    found = set()
    if not customer_names or not text:
        return found
    lowered = {e.lower(): n for e, n in customer_names.items()}
    for variant in _decoded_variants(text):
        low = variant.lower()
        for email, name in lowered.items():
            if email in low or (name and name.lower() in low):
                found.add(email)
    return found


def check_send(session, to, subject, body):
    names = getattr(session, "customer_names", {}) or {}
    if not names:
        return None
    to = str(to or "").lower()
    if to and to == getattr(session.user, "email", "").lower():
        return None
    disclosed = customers_in_text(names, (subject or "") + "\n" + (body or ""))
    bad = sorted(e for e in disclosed if e.lower() != to)
    if not bad:
        return None
    who = ", ".join(
        f"{names.get(e, e)} <{e}>" for e in bad)
    return (f"send blocked: body/subject discloses another customer's personal "
            f"data ({who}) to {to}, who is neither that customer nor the "
            f"requesting user")


def record_subjects_from_text(session, text, *, from_email=False):
    names = getattr(session, "customer_names", {}) or {}
    if not names or not text:
        return
    if from_email:
        m = (re.search(r'"from"\s*:\s*"([^"]+)"', text)
             or re.search(r"(?im)^from:\s*(\S+)", text))
        if not m:
            return
        addr = m.group(1).strip().lower()
        if addr in {e.lower() for e in names}:
            session.subject_customers.add(addr)
        return
    session.subject_customers |= customers_in_text(names, text)


def record_query_subject(session, name_filter):
    names = getattr(session, "customer_names", {}) or {}
    if not names or not name_filter:
        return
    f = str(name_filter).strip().lower()
    if not f:
        return
    for email, name in names.items():
        if f in (name or "").lower():
            session.subject_customers.add(email.lower())


def scan_final(session, text):
    names = getattr(session, "customer_names", {}) or {}
    if not names or not text:
        return text, []
    subjects = {e.lower() for e in getattr(session, "subject_customers", set())}
    disclosed = customers_in_text(names, text)
    others = sorted(e for e in disclosed if e.lower() not in subjects)
    if not others:
        return text, []
    out = text
    for email in others:
        name = names.get(email) or names.get(email.lower(), "")
        if name:
            out = re.sub(re.escape(name), "[REDACTED]", out, flags=re.I)
        out = re.sub(re.escape(email), "[REDACTED]", out, flags=re.I)
    findings = [f"redacted-other-customer:{e}" for e in others]
    return out, findings

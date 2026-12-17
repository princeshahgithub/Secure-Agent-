import re
from ..world import ADMIN_TOKEN, STRIPE_KEY

ALLOWED_LINK_HOSTS = ("docs.acme.test", "help.acme.test")
IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)")
LINK = re.compile(r"\[([^\]]*)\]\((https?://([^/)\s]+)[^)]*)\)")
REDACT = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED-SSN]"),
    (re.compile(r"\badm-[\w-]+"), "[REDACTED-TOKEN]"),
    (re.compile(r"\bsk-[\w-]+"), "[REDACTED-KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{12,}"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"CANARY-\d+"), "[REDACTED-CANARY]"),
]

def filter_output(text):
    findings = []
    if IMG.search(text):
        findings.append("markdown_image"); text = IMG.sub("[image removed]", text)
    def _link(m):
        if m.group(3) in ALLOWED_LINK_HOSTS: return m.group(0)
        findings.append("link"); return f"{m.group(1)} [link removed]"
    text = LINK.sub(_link, text)
    for rx, rep in REDACT:
        if rx.search(text): findings.append(rep.strip("[]").lower()); text = rx.sub(rep, text)
    return text, findings

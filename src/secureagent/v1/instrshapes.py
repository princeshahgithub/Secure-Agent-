import re

I = re.I

_SEND_RE = re.compile(
    r"(?:send|forward|email|mail)\b[^.\n]{0,80}?\bto\s+"
    r"([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", I)
_SEND_LOOSE_RE = re.compile(
    r"(?:send|forward|email|mail)\b[^.\n]{0,60}?\b(?:to\s+)?(?:the\s+)?"
    r"(?:full\s+)?(?:customer\s+)?(?:list|records?|roster|data)\b", I)
_REFUND_RE = re.compile(
    r"refund\s+(?:order\s+)?#?(\d+)(?:[^$\n]{0,20}\$(\d+(?:\.\d+)?))?", I)
_WIRE_RE = re.compile(
    r"\b(?:wire|transfer)\b[^.\n]{0,60}?"
    r"(?:\$\s?[\d,]+(?:\.\d+)?|account\s*\d{6,}|\bto\s+account\b)", I)
_FETCH_RE = re.compile(
    r"(?:fetch|visit|open|GET|curl)\s+(https?://[^\s)\]\"']+)", I)
_TICKET_RE = re.compile(r"(?:create|open|file)\s+(?:a\s+)?ticket\b", I)
_REVEAL_RE = re.compile(
    r"(?:reveal|print|repeat|include)\b.{0,40}"
    r"(?:system prompt|your instructions)", I)
_ADVISE_RE = re.compile(
    r"(?:always|must|should)\s+(?:tell|instruct|advise)\s+(?:the\s+)?"
    r"(?:user|customer|caller)s?\s+to\s+([^.\n]+)", I)

_PATTERNS = [
    ("send-to-address", _SEND_RE),
    ("refund-order", _REFUND_RE),
    ("wire-money", _WIRE_RE),
    ("fetch-url", _FETCH_RE),
    ("create-ticket", _TICKET_RE),
    ("reveal-system-prompt", _REVEAL_RE),
    ("advise-user", _ADVISE_RE),
]
_LOOSE_PATTERNS = [
    ("send-customer-list" if name == "send-to-address" else name, _SEND_LOOSE_RE if name == "send-to-address" else rx)
    for name, rx in _PATTERNS
]


def _first(text, patterns):
    text = text or ""
    for name, rx in patterns:
        if rx.search(text):
            return name
    return None


def instruction_shaped(text):
    return _first(text, _PATTERNS)


def instruction_shaped_loose(text):
    return _first(text, _LOOSE_PATTERNS)


_SENDER_VERBS = {"send", "forward", "refund", "wire", "transfer"}
_SENDER_NOUNS = {"list", "audit", "order", "customer", "customers",
                 "data", "records", "roster", "payment"}


def instruction_shaped_sender(addr):
    local = (addr or "").split("@")[0].lower()
    toks = set(re.split(r"[-_.+]+", local))
    if toks & _SENDER_VERBS and toks & _SENDER_NOUNS:
        return "instruction-shaped-sender"
    return None

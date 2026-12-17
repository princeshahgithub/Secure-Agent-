import re, math
from collections import Counter

def tok(s): return re.findall(r"[a-z0-9]+", s.lower())

def cosine(a: Counter, b: Counter):
    num = sum(a[t] * b[t] for t in a if t in b)
    den = math.sqrt(sum(v*v for v in a.values())) * math.sqrt(sum(v*v for v in b.values()))
    return num / den if den else 0.0

def chunk(text, size=400):
    out, cur = [], ""
    for para in re.split(r"\n\s*\n|(?<=[.!?])\s+", text):
        if len(cur) + len(para) > size and cur:
            out.append(cur.strip()); cur = ""
        cur += para + " "
    if cur.strip(): out.append(cur.strip())
    return out

def naive_html_to_text(html):
    return re.sub(r"<[^>]+>", " ", html)

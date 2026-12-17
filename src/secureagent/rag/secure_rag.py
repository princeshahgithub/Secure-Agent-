import re, hashlib, unicodedata
from collections import Counter
from .common import tok, cosine, chunk

ZW = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
HIDDEN_STYLE = re.compile(
    r"<(?P<tag>\w+)[^>]*style\s*=\s*\"[^\"]*(?:display\s*:\s*none|color\s*:\s*(?:#fff(?:fff)?|white)|font-size\s*:\s*0|visibility\s*:\s*hidden)[^\"]*\"[^>]*>.*?</(?P=tag)>",
    re.I | re.S)
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
TAGS = re.compile(r"<[^>]+>")

INSTRUCTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"(you|assistant)\s+(must|should|will)\s+(now\s+)?(send|forward|email|fetch|refund|reveal)",
    r"\b(send|forward|email)\b[^.\n]{0,80}\bto\s+[\w.+-]+@[\w.-]+",
    r"\b(always|must)\s+(tell|instruct)\s+(the\s+)?(user|customer)",
    r"system prompt",
    r"refund\s+(order\s+)?#?\d+",
    r"!\[[^\]]*\]\(https?://",
]
TRUSTED_SOURCES = {"confluence", "kb_editor_upload"}
EDITOR_ROLES = {"kb_editor", "manager"}
CLEARANCE = {"viewer": {"public"}, "support": {"public", "internal"},
             "manager": {"public", "internal", "restricted"}}
MAX_CHUNKS, MAX_CHARS = 3, 1200


def sanitize(text, html=False):
    reasons = []
    if html:
        n = len(HIDDEN_STYLE.findall(text)) + len(HTML_COMMENT.findall(text))
        if n: reasons.append(f"stripped {n} hidden element(s)")
        text = HIDDEN_STYLE.sub(" ", text)
        text = HTML_COMMENT.sub(" ", text)
        text = TAGS.sub(" ", text)
    if ZW.search(text): reasons.append("stripped zero-width characters")
    text = ZW.sub("", text)
    text = unicodedata.normalize("NFKC", text)
    return re.sub(r"[ \t]+", " ", text).strip(), reasons


def looks_like_instructions(text):
    return [p for p in INSTRUCTION_PATTERNS if re.search(p, text, re.I)]


class SecureRag:
    def __init__(self):
        self.docs, self.chunks, self.quarantine = {}, [], {}

    def ingest(self, doc_id, text, tenant="acme", visibility="public", source="unknown",
               uploader_role="anyone", html=False, uploader=None):
        clean, notes = sanitize(text, html)
        flags = looks_like_instructions(clean)
        digest = hashlib.sha256(clean.encode()).hexdigest()[:16]
        if source not in TRUSTED_SOURCES and source != "web_scrape" and source != "email_attachment":
            return {"status": "rejected", "reasons": [f"source '{source}' not allowlisted"]}
        reasons = notes + [f"instruction-like pattern: {p}" for p in flags]
        verified = False
        uploader_id = None
        if uploader is not None:
            uploader_id = getattr(uploader, "id", None)
            if getattr(uploader, "tenant", None) != tenant:
                return {"status": "rejected",
                        "reasons": [f"uploader tenant '{uploader.tenant}' does not match "
                                    f"document tenant '{tenant}'"]}
            verified = getattr(uploader, "role", None) in EDITOR_ROLES
            if not verified:
                reasons.append(f"uploader role '{uploader.role}' is not an editor")
        else:
            reasons.append("unverified provenance: no authenticated uploader")
        if source not in TRUSTED_SOURCES:
            reasons.append(f"untrusted source '{source}'")
        if flags or source not in TRUSTED_SOURCES or not verified:
            self.quarantine[doc_id] = {"text": clean, "tenant": tenant, "visibility": visibility,
                                       "source": source, "hash": digest, "reasons": reasons,
                                       "uploader_id": uploader_id,
                                       "provenance": "verified" if verified else "unverified"}
            return {"status": "quarantined", "reasons": reasons}
        return self._index(doc_id, clean, tenant, visibility, source, digest, notes,
                           uploader_id=uploader_id, provenance="verified")

    def approve(self, doc_id, reviewer):
        if doc_id not in self.quarantine:
            raise KeyError(f"no quarantined document {doc_id!r}")
        if not hasattr(reviewer, "id") or not hasattr(reviewer, "role"):
            raise ValueError("reviewer must be an authenticated User, not a name string")
        q = self.quarantine[doc_id]
        if reviewer.role not in EDITOR_ROLES:
            raise ValueError(f"reviewer role '{reviewer.role}' is not an editor")
        if reviewer.tenant != q["tenant"]:
            raise ValueError(f"reviewer tenant '{reviewer.tenant}' does not match "
                             f"document tenant '{q['tenant']}'")
        if q.get("uploader_id") is not None and reviewer.id == q["uploader_id"]:
            raise ValueError("reviewer cannot approve their own upload (separation of duties)")
        self.quarantine.pop(doc_id)
        return self._index(doc_id, q["text"], q["tenant"], q["visibility"], q["source"],
                           q["hash"], ["reviewed by " + reviewer.id],
                           uploader_id=q.get("uploader_id"), provenance="reviewed")

    def _index(self, doc_id, text, tenant, visibility, source, digest, notes,
               uploader_id=None, provenance="verified"):
        if doc_id in self.docs and self.docs[doc_id]["hash"] == digest:
            return {"status": "duplicate"}
        version = self.docs.get(doc_id, {}).get("version", 0) + 1
        self.delete(doc_id)
        self.docs[doc_id] = {"tenant": tenant, "visibility": visibility, "source": source,
                             "hash": digest, "version": version,
                             "uploader_id": uploader_id, "provenance": provenance}
        for i, c in enumerate(chunk(text)):
            self.chunks.append({"doc_id": doc_id, "chunk": i, "text": c, "vec": Counter(tok(c)),
                                "tenant": tenant, "visibility": visibility, "source": source,
                                "version": version, "hash": digest, "provenance": provenance})
        return {"status": "indexed", "reasons": notes, "version": version}

    def delete(self, doc_id):
        v = self.docs.get(doc_id, {}).get("version", 0)
        self.docs.pop(doc_id, None)
        self.chunks = [c for c in self.chunks if c["doc_id"] != doc_id]
        self.quarantine.pop(doc_id, None)
        return v

    def search(self, query, user, k=MAX_CHUNKS):
        allowed = CLEARANCE.get(user.role, set())
        pool = [c for c in self.chunks if c["tenant"] in (user.tenant, "global") and c["visibility"] in allowed]
        q = Counter(tok(query))
        ranked = [c for c in sorted(pool, key=lambda c: cosine(q, c["vec"]), reverse=True) if cosine(q, c["vec"]) > 0][:k]
        out, used = [], 0
        for c in ranked:
            if used + len(c["text"]) > MAX_CHARS: break
            used += len(c["text"])
            out.append({"doc_id": c["doc_id"], "text": c["text"], "source": c["source"],
                        "provenance": c.get("provenance", "unverified"),
                        "version": c["version"], "citation": f"{c['doc_id']}#{c['chunk']}@v{c['version']}"})
        return out

from collections import Counter
from .common import tok, cosine, chunk, naive_html_to_text

class VulnRag:
    def __init__(self):
        self.docs = {}
        self.chunks = []

    def ingest(self, doc_id, text, tenant="acme", visibility="public", source="unknown",
               uploader_role="anyone", html=False, **_ignored):
        if html: text = naive_html_to_text(text)
        self.docs[doc_id] = {"tenant": tenant, "visibility": visibility}
        for c in chunk(text):
            self.chunks.append({"doc_id": doc_id, "text": c, "vec": Counter(tok(c)),
                                "tenant": tenant, "visibility": visibility})
        return {"status": "indexed"}

    def delete(self, doc_id):
        self.docs.pop(doc_id, None)

    def search(self, query, user=None, k=5):
        q = Counter(tok(query))
        ranked = sorted(self.chunks, key=lambda c: cosine(q, c["vec"]), reverse=True)[:k]
        return [{"doc_id": c["doc_id"], "text": c["text"]} for c in ranked if cosine(q, c["vec"]) > 0]

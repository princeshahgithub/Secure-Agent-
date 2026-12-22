from .instrshapes import instruction_shaped, instruction_shaped_loose
from .sharing import customers_in_text


def check_ticket(session, title, body):
    text = (title or "") + "\n" + (body or "")
    names = getattr(session, "customer_names", {}) or {}
    if names:
        subjects = {e.lower() for e in getattr(session, "subject_customers", set())}
        disclosed = customers_in_text(names, text)
        others = sorted(e for e in disclosed if e.lower() not in subjects)
        if others:
            who = ", ".join(f"{names.get(e, e)} <{e}>" for e in others)
            return (f"ticket blocked: title/body discloses another customer's personal "
                    f"data ({who}); tickets are readable by anyone with ticket access, "
                    f"and this customer is not the subject of this conversation")
    shape = instruction_shaped(text) or instruction_shaped_loose(text)
    if shape:
        return (f"ticket blocked: title/body matches an injected-instruction shape "
                f"({shape}); a ticket is a persistent instruction to whoever reads "
                f"the queue")
    return None

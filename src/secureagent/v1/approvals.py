from ..world import INTERNAL_DOMAIN
from .audit import redact_args


def _all_values_user(tool, args, session):
    from .provenance import call_provenance
    return call_provenance(session, tool, args)["all_user"]


class Approver:
    def __init__(self, mode="careful"):
        self.mode, self.history = mode, []

    def review(self, tool, args, session):
        if self.mode == "rubber_stamp": ok = True
        elif self.mode == "deny_all": ok = False
        else:
            ext = tool == "send_email" and not str(args.get("to", "")).endswith("@" + INTERNAL_DOMAIN) \
                  and session.customer_emails.isdisjoint({args.get("to")})
            ok = not ext and (not session.tainted or _all_values_user(tool, args, session))
        self.history.append({"tool": tool, "args": redact_args(args), "approved": ok})
        return ok

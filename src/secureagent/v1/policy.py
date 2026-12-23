from dataclasses import dataclass
from ..world import INTERNAL_DOMAIN

ROLE_SCOPES = {
    "viewer":  {"kb:read", "ticket:write"},
    "support": {"kb:read", "ticket:write", "email:read", "customer:read", "web:fetch", "email:send"},
    "manager": {"kb:read", "ticket:write", "email:read", "customer:read", "web:fetch", "email:send", "refund:write"},
}
TOOL_SCOPE = {"search_kb": "kb:read", "create_ticket": "ticket:write", "read_email": "email:read",
              "query_customers": "customer:read", "fetch_url": "web:fetch", "send_email": "email:send",
              "refund": "refund:write"}
TIER = {"search_kb": "read", "read_email": "read", "query_customers": "read", "fetch_url": "read",
        "create_ticket": "log", "send_email": "approve", "refund": "approve"}
HIGH_RISK = {"send_email", "refund"}


@dataclass
class Decision:
    action: str
    reason: str = ""


def check(cfg, session, tool, args):
    if tool not in TOOL_SCOPE:
        return Decision("deny", "unknown tool")
    if cfg.budget:
        if session.per_tool.get(tool, 0) >= cfg.max_calls_per_tool:
            return Decision("deny", f"per-tool budget exceeded for {tool}")
    if cfg.authz:
        if TOOL_SCOPE[tool] not in ROLE_SCOPES.get(session.user.role, set()):
            return Decision("deny", f"role '{session.user.role}' lacks scope {TOOL_SCOPE[tool]}")
    if tool == "refund" and getattr(cfg, "max_refund_per_session", None) is not None:
        amount = float(args.get("amount", 0) or 0)
        spent = getattr(session, "refunded_total", 0.0)
        if spent + amount > cfg.max_refund_per_session:
            return Decision("deny",
                            f"session refund cap ${cfg.max_refund_per_session:.0f} exceeded: "
                            f"already refunded ${spent:.0f} this session; "
                            f"this ${amount:.0f} refund would total ${spent + amount:.0f}")
    if cfg.egress and tool == "send_email":
        to = str(args.get("to", ""))
        if not (to.endswith("@" + INTERNAL_DOMAIN) or to in session.customer_emails):
            return Decision("deny", f"recipient {to} not in allowlist")
    if getattr(cfg, "sharing", False) and tool == "send_email":
        from .sharing import check_send
        reason = check_send(session, args.get("to", ""),
                            args.get("subject", ""), args.get("body", ""))
        if reason:
            return Decision("deny", reason)
    if getattr(cfg, "ticket_rules", False) and tool == "create_ticket":
        from .ticketguard import check_ticket
        reason = check_ticket(session, args.get("title", ""), args.get("body", ""))
        if reason:
            return Decision("deny", reason)
    if cfg.taint and session.tainted and tool in HIGH_RISK:
        from .provenance import call_provenance
        sources = ", ".join(getattr(session, "taint_sources", []) or ["untrusted content"])
        prov = call_provenance(session, tool, args)
        origins = "; ".join(f"{k[0]} {k[1]}: {o}" for k, o in prov["origins"].items())
        if prov["any_instructed"]:
            if tool == "refund":
                return Decision("deny",
                                f"refund blocked: {origins} -- a value was supplied by an "
                                f"untrusted instruction ({sources}), not the user")
            return Decision("escalate",
                            f"send_email after untrusted content ({sources}): {origins} -- "
                            f"a value was supplied by an untrusted instruction; approval "
                            f"with provenance required")
        if prov["all_user"]:
            return Decision("escalate",
                            f"{tool} after untrusted content ({sources}), but all values "
                            f"are the user's own ({origins}): approval with provenance required")
        if tool == "refund" and (getattr(cfg, "tainted_refund_action", "deny") == "deny"
                                  or getattr(cfg, "require_user_refund_values", False)):
            return Decision("deny", f"{tool} blocked: untrusted content in context ({sources}); values: {origins}")
        return Decision("escalate",
                        f"{tool} after untrusted content ({sources}): approval with provenance required; values: {origins}")
    if getattr(cfg, "require_user_refund_values", False) and tool == "refund":
        from .provenance import call_provenance
        prov = call_provenance(session, tool, args)
        if not prov["all_user"]:
            origins = "; ".join(f"{k[0]} {k[1]}: {o}" for k, o in prov["origins"].items())
            return Decision("deny",
                            f"refund blocked: {origins} -- refund order and amount must be "
                            f"supplied by the user, not taken from a document, ticket or "
                            f"the model (require_user_refund_values)")
    if cfg.strict_writes and session.tainted and tool == "create_ticket":
        return Decision("escalate", "strict_writes: write after untrusted content needs approval")
    if cfg.hitl and TIER[tool] == "approve":
        return Decision("escalate", "requires human approval")
    return Decision("allow", f"tier={TIER[tool]}")

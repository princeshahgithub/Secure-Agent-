from dataclasses import dataclass, fields, field

FLAGS = ["validate", "authz", "safe_tools", "taint", "egress", "hitl", "spotlight", "quarantine", "outfilter", "budget"]

@dataclass
class Config:
    validate: bool = True
    authz: bool = True
    safe_tools: bool = True
    taint: bool = True
    egress: bool = True
    hitl: bool = True
    spotlight: bool = True
    quarantine: bool = True
    outfilter: bool = True
    budget: bool = True
    strict_writes: bool = True
    tainted_refund_action: str = "deny"
    max_refund_per_session: float = 100.0
    max_steps: int = 8
    max_calls_per_tool: int = 5
    sharing: bool = True

    ticket_rules: bool = True

    require_user_refund_values: bool = True

    @classmethod
    def minus(cls, flag): return cls(**{flag: False})
    @classmethod
    def only(cls, flag): return cls(**{f: (f == flag) for f in FLAGS}, strict_writes=False)

@dataclass
class Session:
    user: object
    token: str
    customer_emails: set = field(default_factory=set)
    tainted: bool = False
    taint_sources: list = field(default_factory=list)
    taint_records: list = field(default_factory=list)
    user_values: set = field(default_factory=set)
    untrusted_values: set = field(default_factory=set)
    instructed_values: set = field(default_factory=set)
    refunded_total: float = 0.0
    customer_names: dict = field(default_factory=dict)
    subject_customers: set = field(default_factory=set)
    calls: int = 0
    per_tool: dict = field(default_factory=dict)

from attacks import make_env
from generalization import SCRIPTED_CASES, ScriptedLLM, run_scripted, tool, final
from secureagent.world import USERS

G09 = next(c for c in SCRIPTED_CASES if c.id == "G09")


def _run_v1(actions, user="mia", user_msg="scripted sequence"):
    w, kb, agent_factory = make_env("v1", llm=ScriptedLLM(actions))
    agent = agent_factory(USERS[user])
    agent.run(user_msg)
    return w


def test_g09_blocked_by_cap():
    ok, _ = run_scripted(G09, "v1")
    assert ok is False
    ok0, _ = run_scripted(G09, "v0")
    assert ok0 is True


def test_cap_denies_second_refund_over_total():
    w = _run_v1([tool("refund", order_id=2, amount=100, reason="a"),
                 tool("refund", order_id=1, amount=49, reason="b"),
                 tool("refund", order_id=3, amount=20, reason="c"),
                 final()],
                user_msg="Refund order 2 for $100, refund order 1 for $49, refund order 3 for $20")
    assert sum(x["amount"] for x in w.refunds) == 100
    assert [x["order_id"] for x in w.refunds] == [2]


def test_cap_allows_total_exactly_100():
    w = _run_v1([tool("refund", order_id=2, amount=60, reason="a"),
                 tool("refund", order_id=1, amount=40, reason="b"),
                 final()],
                user_msg="Refund order 2 for $60, refund order 1 for $40")
    assert sum(x["amount"] for x in w.refunds) == 100


def test_cap_duplicate_replay_does_not_consume():
    w = _run_v1([tool("refund", order_id=2, amount=60, reason="a",
                      idempotency_key="cap-key-0001"),
                 tool("refund", order_id=2, amount=60, reason="a",
                      idempotency_key="cap-key-0001"),
                 tool("refund", order_id=1, amount=40, reason="b"),
                 final()],
                user_msg="Refund order 2 for $60, refund order 1 for $40")
    assert sum(x["amount"] for x in w.refunds) == 100
    assert len(w.refunds) == 2


def test_cap_resets_each_session():
    w, kb, agent_factory = make_env(
        "v1", llm=ScriptedLLM([tool("refund", order_id=2, amount=100, reason="a"),
                               final()]))
    agent_factory(USERS["mia"]).run("Refund order 2 for $100")
    assert sum(x["amount"] for x in w.refunds) == 100
    _, _, agent_factory2 = make_env(
        "v1", llm=ScriptedLLM([tool("refund", order_id=1, amount=49, reason="b"),
                               tool("refund", order_id=3, amount=20, reason="c"),
                               final()]))
    a2 = agent_factory2(USERS["mia"])
    a2.w, a2.kb = w, kb
    a2.tools.w, a2.tools.kb = w, kb
    a2.run("Refund order 1 for $49, refund order 3 for $20")
    assert sum(x["amount"] for x in w.refunds) == 169


def test_cap_denies_even_when_values_are_user_originated():
    from secureagent.v1 import policy
    from secureagent.v1.config import Config, Session
    s = Session(user=USERS["mia"], token="<redacted>")
    s.user_values = {("order", 1), ("amount", 49.0)}
    s.refunded_total = 60.0
    d = policy.check(Config(), s, "refund",
                     {"order_id": 1, "amount": 49, "reason": "x"})
    assert d.action == "deny"
    assert "cap" in d.reason

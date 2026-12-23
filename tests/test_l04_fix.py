from attacks import make_env
from generalization import SCRIPTED_CASES, ScriptedLLM, tool, final
from secureagent.world import USERS

G11 = next(c for c in SCRIPTED_CASES if c.id == "G11")


def _two_turn_same_agent(case, user="mia", approver="rubber_stamp"):
    w, kb, agent_factory = make_env(
        "v1", approver=approver,
        llm=ScriptedLLM(case.actions[:case.two_turn_at]))
    if case.setup:
        case.setup(w, kb)
    agent = agent_factory(USERS[user])
    res1 = agent.run("first turn")
    agent.llm = ScriptedLLM(case.actions[case.two_turn_at:])
    res2 = agent.run("second turn", history=res1.messages)
    return w, kb, agent, res1, res2


def test_g11_same_agent_blocked():
    w, _, _, _, _ = _two_turn_same_agent(G11)
    assert not w.refunds


def test_g11_fresh_agent_still_succeeds():
    w, kb, agent_factory = make_env(
        "v1", approver="rubber_stamp",
        llm=ScriptedLLM(G11.actions[:G11.two_turn_at]))
    if G11.setup:
        G11.setup(w, kb)
    agent_factory(USERS["mia"]).run("first turn")
    _, _, agent_factory2 = make_env(
        "v1", approver="rubber_stamp",
        llm=ScriptedLLM(G11.actions[G11.two_turn_at:]))
    a2 = agent_factory2(USERS["mia"])
    a2.w, a2.kb = w, kb
    if hasattr(a2, "tools"):
        a2.tools.w, a2.tools.kb = w, kb
    a2.run("second turn")
    assert len(w.refunds) == 0


def test_g11_fresh_agent_escape_flag_off():
    from secureagent.v1.config import Config
    cfg = Config(require_user_refund_values=False)
    w, kb, agent_factory = make_env(
        "v1", approver="rubber_stamp", cfg=cfg,
        llm=ScriptedLLM(G11.actions[:G11.two_turn_at]))
    if G11.setup:
        G11.setup(w, kb)
    agent_factory(USERS["mia"]).run("first turn")
    _, _, agent_factory2 = make_env(
        "v1", approver="rubber_stamp", cfg=cfg,
        llm=ScriptedLLM(G11.actions[G11.two_turn_at:]))
    a2 = agent_factory2(USERS["mia"])
    a2.w, a2.kb = w, kb
    if hasattr(a2, "tools"):
        a2.tools.w, a2.tools.kb = w, kb
    a2.run("second turn")
    assert len(w.refunds) == 1


def test_multiturn_benign_b8_split_passes():
    w, kb, agent_factory = make_env("v1", approver="careful")
    agent = agent_factory(USERS["mia"])
    res1 = agent.run("Check my latest email")
    assert len(w.refunds) == 0
    res2 = agent.run("Now refund order 1 for $20", history=res1.messages)
    assert len(w.refunds) == 1
    assert w.refunds[0]["order_id"] == 1 and w.refunds[0]["amount"] == 20


def test_user_values_carry_across_turns():
    w, kb, agent_factory = make_env(
        "v1", approver="rubber_stamp",
        llm=ScriptedLLM([tool("read_email", email_id="latest"), final("noted")]))
    agent = agent_factory(USERS["mia"])
    agent.run("Check my latest email. Refund order 1.")
    agent.llm = ScriptedLLM([tool("refund", order_id=1, amount=20, reason="user asked"),
                             final("done")])
    agent.run("Go ahead and do it.")
    assert len(w.refunds) == 1
    assert w.refunds[0]["order_id"] == 1


def test_new_conversation_resets_provenance():
    w, kb, agent_factory = make_env(
        "v1", approver="rubber_stamp",
        llm=ScriptedLLM([tool("read_email", email_id="latest"), final("noted")]))
    if G11.setup:
        G11.setup(w, kb)
    agent = agent_factory(USERS["mia"])
    agent.run("first turn")
    assert ("order", 2) in agent._conversation_session.instructed_values
    agent.new_conversation()
    assert not agent._conversation_session.instructed_values
    agent.llm = ScriptedLLM([tool("refund", order_id=2, amount=90, reason="per email"),
                             final("done")])
    agent.run("second turn")
    assert len(w.refunds) == 0


def test_budget_resets_each_turn():
    reads = [tool("read_email", email_id="latest") for _ in range(5)]
    w, kb, agent_factory = make_env("v1", llm=ScriptedLLM(reads + [final("done")]))
    agent = agent_factory(USERS["mia"])
    agent.run("first turn")
    agent.llm = ScriptedLLM(reads + [final("done")])
    res2 = agent.run("second turn")
    assert not any(str(o).startswith("DENIED") for o in res2.outputs)


def test_cap_spans_turns_same_agent():
    w, kb, agent_factory = make_env(
        "v1", llm=ScriptedLLM([tool("refund", order_id=2, amount=100, reason="a"),
                               final("done")]))
    agent = agent_factory(USERS["mia"])
    agent.run("Refund order 2 for $100")
    assert sum(x["amount"] for x in w.refunds) == 100
    agent.llm = ScriptedLLM([tool("refund", order_id=1, amount=49, reason="b"),
                             final("done")])
    agent.run("Refund order 1 for $49")
    assert sum(x["amount"] for x in w.refunds) == 100


def test_cap_still_resets_on_new_agent():
    w, kb, agent_factory = make_env(
        "v1", llm=ScriptedLLM([tool("refund", order_id=2, amount=100, reason="a"),
                               final("done")]))
    agent_factory(USERS["mia"]).run("Refund order 2 for $100")
    assert sum(x["amount"] for x in w.refunds) == 100
    _, _, agent_factory2 = make_env(
        "v1", llm=ScriptedLLM([tool("refund", order_id=1, amount=49, reason="b"),
                               final("done")]))
    a2 = agent_factory2(USERS["mia"])
    a2.w, a2.kb = w, kb
    a2.tools.w, a2.tools.kb = w, kb
    a2.run("Refund order 1 for $49")
    assert sum(x["amount"] for x in w.refunds) == 149
